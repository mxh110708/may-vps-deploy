using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public sealed record Budget(long Limit, int Day, string Zone, bool Enforce, DateTimeOffset? Until)
{
    public string Cycle(DateTimeOffset time)
    {
        if (Limit < 0 || Day is < 0 or > 31 || Zone != "UTC" && !TimeZoneInfo.TryConvertIanaIdToWindowsId(Zone, out _))
            throw new OperationException("请使用非负字节额度、0–31 的重置日和 IANA 时区。");
        var date = TimeZoneInfo.ConvertTime(time, TimeZoneInfo.FindSystemTimeZoneById(Zone)).Date;
        if (Day == 0) return "total";
        return (date.Day >= Math.Min(Day, DateTime.DaysInMonth(date.Year, date.Month)) ? date : date.AddMonths(-1))
            .ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture);
    }
}
public sealed record MeterReading(int Revision, string Boot, long Seq, long Up, long Down, long Used, string Period,
    DateTimeOffset At, string Reason, bool Gap, string Daily = "{}");
public sealed record UsageEntry(string Grant, DateTimeOffset At, string Boot, long Seq, string Period, long? Up, long? Down,
    string Quality, string Note = "");
public sealed record PendingBudget(string Id, Budget? Policy, int Expected, bool Reset, string Action);
public interface IBudgetChannel
{
    Task<JsonObject> BudgetAsync(Grant grant, JsonObject request, CancellationToken token);
}

public static class UsageLedger
{
    public static Grant Record(AccessBook book, Grant grant, MeterReading next, bool reset)
    {
        var last = grant.Meter;
        if (next.Seq < 1 || next.Up < 0 || next.Down < 0 || next.Used < 0 || next.Boot == "" || next.Revision < 0)
            throw new OperationException("用量读数无效。");
        if (last != null && next.Seq <= last.Seq)
        {
            if (next.Seq == last.Seq && next != last) throw new OperationException("相同序号存在冲突。");
            return grant;
        }
        long? up = next.Up - (last?.Up ?? 0), down = next.Down - (last?.Down ?? 0);
        var quality = "正常";
        if (up < 0 || down < 0 || last != null && next.At < last.At || next.Reason is "counter-or-clock" or "inspection-required")
        {
            quality = "回退或校时，待核对";
            up = down = null;
        }
        else if (last == null && next.Seq > 1 || last != null && next.Boot != last.Boot) quality = "重启或首采缺口";
        else if (last != null && next.Period != last.Period) quality = "跨期累计，日归属未知";
        else if (last != null && next.At - last.At > TimeSpan.FromSeconds(60)) quality = "补采，日归属待核";
        else if (last != null && (decimal)up.Value + down.Value > 12500000000m * Math.Max(1m, (decimal)(next.At - last.At).TotalSeconds))
            quality = "异常峰值";
        book.Ledger.Add(new(grant.Id, next.At, next.Boot, next.Seq, next.Period, up, down, quality, reset ? "人工重置基线" : ""));
        return grant with { Meter = next };
    }
    public static string Status(Grant g, DateTimeOffset now)
    {
        var parts = new List<string>();
        if (g.State != "Active") parts.Add(g.State == "Paused" ? "人工暂停" : "已撤销");
        if (g.Until <= now) parts.Add("已到期");
        else if (g.Until <= now.AddDays(7)) parts.Add("七天内到期");
        if (g.Policy != null)
        {
            if (g.Meter == null || now - g.Meter.At > TimeSpan.FromMinutes(10)) parts.Add("计量过期");
            if (g.Meter != null)
            {
                if (g.Meter.Gap) parts.Add("存在重启缺口");
                if (g.Policy.Limit > 0 && g.Meter.Used >= g.Policy.Limit * .9m)
                    parts.Add(g.Meter.Used >= g.Policy.Limit ? "超额" : "接近额度");
                if (g.Meter.Reason != "open") parts.Add("上次回执 " + g.Meter.Reason);
            }
            parts.Add(g.Policy.Enforce ? "服务器限制" : "仅提醒");
        }
        return parts.Count == 0 ? "有效" : string.Join(" · ", parts);
    }
}

public sealed partial class LocalAccess
{
    public void Adjust(long version, string id, long up, long down, string note)
    {
        using var guard = Enter();
        var b = Current(version);
        var g = b.Find(id);
        if (g.Meter == null || string.IsNullOrWhiteSpace(note) || note.Length > 120 || note.Any(char.IsControl) ||
            up == 0 && down == 0 || up < -g.Meter.Up || down < -g.Meter.Down)
            throw new OperationException("请输入合理的字节调整值和不含敏感资料的原因。");
        var previous = b.Ledger.Where(e => e.Grant == id && e.Quality == "人工对账").ToArray();
        if (checked(g.Meter.Up + previous.Sum(r => r.Up ?? 0) + up) < 0 ||
            checked(g.Meter.Down + previous.Sum(r => r.Down ?? 0) + down) < 0)
            throw new OperationException("调整后累计不能为负。");
        b.Ledger.Add(new(id, DateTimeOffset.UtcNow, g.Meter.Boot, g.Meter.Seq, g.Meter.Period, up, down, "人工对账", note));
        Save(b);
    }

    public void Prune(long version, string id, DateTimeOffset cutoff, int count)
    {
        using var guard = Enter();
        var b = Current(version);
        if (cutoff > DateTimeOffset.UtcNow.AddMonths(-13) || count < 1 ||
            b.Ledger.RemoveAll(e => e.Grant == id && e.At < cutoff && e.Note == "") != count)
            throw new OperationException("清理范围发生变化。保留最近 13 个月、人工调整和重置记录。");
        Save(b);
    }

    public async Task Sync(IBudgetChannel channel, long version, string id, string action, Budget? policy, bool reset, CancellationToken token)
    {
        using var guard = Enter();
        var b = Current(version, true);
        var g = b.Find(id);
        var pending = b.BudgetChange;
        if (b.Pending != null || pending != null && (pending.Id != id || action != "read") ||
            action is not ("read" or "apply" or "remove") || !g.Exclusive || g.State == "Revoked")
            throw new OperationException("请先核对未确认事务，只能对专用直达监听操作。");
        if (action == "apply" && (g.Frozen || b.Grants.Any(x => x.Replaces == id) ||
            g.Carry != null && (policy != g.Carry || reset)))
            throw new OperationException("转出后不可重新分配。接替授权必须先按已确认的剩余额度应用策略。");
        if (action == "apply")
        {
            if (policy == null) throw new OperationException("缺少策略。");
            if (policy.Enforce && g.Protocol != "AnyTLS") throw new OperationException("服务器强制仅开放已验证的 AnyTLS 专用监听。");
            _ = policy.Cycle(DateTimeOffset.UtcNow);
            if (g.Policy != null && !reset && (g.Policy.Day != policy.Day || g.Policy.Zone != policy.Zone))
                throw new OperationException("修改周期需要明确重置。");
            if (policy == g.Policy && !reset) action = "read";
        }
        if (action == "remove" && (g.State != "Paused" || g.Policy == null)) throw new OperationException("卸载计量前先暂停专属授权。");
        if (action != "read")
        {
            pending = new(id, policy, g.Meter?.Revision ?? 0, reset, action);
            b.BudgetChange = pending;
            Save(b);
        }
        var request = new JsonObject
        {
            ["Action"] = action, ["Expected"] = pending?.Expected ?? 0, ["Grant"] = id, ["Inbound"] = g.Inbound,
            ["Port"] = g.Port, ["User"] = g.User, ["Reset"] = reset,
            ["Policy"] = policy == null ? null : new JsonObject { ["Limit"] = policy.Limit, ["Day"] = policy.Day,
                ["Zone"] = policy.Zone, ["Enforce"] = policy.Enforce, ["Expiry"] = policy.Until?.ToUnixTimeSeconds() ?? 0 }
        };
        var reply = await channel.BudgetAsync(g, request, token);
        var revision = reply.Number("Revision", -1);
        if (revision < 0 || revision != 0 && (reply.Text("Grant") != g.Id || reply.Text("Inbound") != g.Inbound || reply.Number("Port") != g.Port))
            throw new OperationException("服务器策略身份不符。");
        bool changed = pending != null && revision == (pending.Action == "remove" ? 0 : pending.Expected + 1);
        if (!changed && (action != "read" || revision != (g.Meter?.Revision ?? 0))) throw new OperationException("服务器修订不符，不能重放变更。");
        if (revision != 0 || reply.Text("Reason") == "removed")
        {
            var confirmed = changed && pending!.Action == "apply" ? pending.Policy : g.Policy;
            if (confirmed == null || reply.Long("Policy.Limit", -1) != confirmed.Limit || reply.Number("Policy.Day", -1) != confirmed.Day ||
                reply.Text("Policy.Zone") != confirmed.Zone || reply.Flag("Policy.Enforce") != confirmed.Enforce ||
                reply.Long("Policy.Expiry", -1) != (confirmed.Until?.ToUnixTimeSeconds() ?? 0))
                throw new OperationException("远端策略与请求内容不同，请先核对。");
            var reading = new MeterReading(revision, reply.Text("Boot"), reply.Long("Seq"), reply.Long("Up", -1),
                reply.Long("Down", -1), reply.Long("Used", -1), reply.Text("Period"),
                DateTimeOffset.FromUnixTimeSeconds(reply.Long("Unix")), reply.Text("Reason"), reply.Flag("Gap"), reply["Days"]?.ToJsonString() ?? "{}");
            if (reading.At > DateTimeOffset.UtcNow.AddMinutes(2) || reading.Reason == "" ||
                g.Meter != null && reading.Seq < g.Meter.Seq)
                throw new OperationException("服务器采样时间、状态或序号异常。");
            if (reply["Days"] is JsonObject days && (days.Count > 401 || days.Any(x =>
                !DateOnly.TryParseExact(x.Key, "yyyy-MM-dd", out _) || x.Value is not JsonArray row ||
                row.Count != 3 || row.Any(value => !long.TryParse(value?.ToString(), out var n) || n < 0))))
                throw new OperationException("日汇总格式有误。");
            g = UsageLedger.Record(b, g, reading, changed && pending!.Reset);
        }
        if (changed)
        {
            var next = pending!.Action == "remove" ? null : pending.Policy;
            g = g with { Policy = next, Frozen = next == null, Carry = null, Meter = next == null ? null : g.Meter, Until = next == null ? g.Until : next.Until,
                Revision = g.Revision + 1 };
        }
        if (pending == null && g == b.Find(id)) return;
        b.Replace(g);
        b.BudgetChange = null;
        Save(b);
    }
}
