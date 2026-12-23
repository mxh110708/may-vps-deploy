using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private readonly JsonObject accessQuery = new();

    private async Task<bool> AccessDialog(string title, UIElement content, string confirm) =>
        await ShowDialog(OperationDialog(title, DialogScroll(content), confirm)) == ContentDialogResult.Primary;

    private async Task AccessWork(string title, Func<CancellationToken, Task> run)
    {
        try { await RunBackground(title, token => Task.Run(() => run(token), token)); }
        finally { if (!closing) SelectPage("access"); }
    }

    private static DateTimeOffset? Deadline(string value)
    {
        if (value == "") return null;
        if (!DateTimeOffset.TryParse(value, out var date)) throw new OperationException("期限无效，建议输入带时区的日期时间。");
        return date;
    }

    private void AccessPage()
    {
        var access = new LocalAccess(store);
        if (access.DirectoryMissing)
        {
            page.Children.Add(Card(Column(Text("本地使用者目录丢失，已暂停变更和交付。"),
                Action("核对最后确认的备份", async () =>
                {
                    var path = await PickFile(false, ".maybackup");
                    if (path == null) return;
                    var review = access.Inspect(path);
                    if (!await AccessDialog("恢复使用者目录", Text($"修订 {review.Version} · {review.Recipients} 人 · {review.Instances} 台机器。需逐机只读核对，保留现行密钥。"), "核对并恢复")) return;
                    await AccessWork("核对目录", token => access.RestoreDirectory(review, engine, token));
                }))));
            return;
        }
        var book = access.Read();
        var reconciliationProgress = new Progress<TaskProgress>(ExecutionProgress);
        var now = DateTimeOffset.UtcNow;
        var search = Field("搜索别名、分组、标签、实例、端点或授权 ID", accessQuery, "Text");
        var filter = Choice("授权状态", accessQuery, "State", [("", "所有人"), ("Active", "启用"), ("Paused", "暂停"), ("Revoked", "已撤销"), ("Attention", "需留意")]);
        page.Children.Add(Card(Column(Text("使用者与授权", 20),
            Text("自用身份保持未分配。这里只管理独立凭据，所有交付都要手工保存。到期默认仅阻止导出。", 13, true),
            Fields(search, filter), Fields(Action("查询 / 刷新", () => { SelectPage("access"); return Task.CompletedTask; }),
                Action("新建使用者", () => PersonForm(book, new(InboundCatalog.NewId(), "")), true)))));
        if (book.Pending is { } pending)
            page.Children.Add(Card(Column(Text("操作待核对 · " + pending.Target.Instance + " · " + pending.Action, 16),
                Text("请先在任务记录中核对未结事务。核对只读取当前状态并重新验收，不重发原操作。"),
                Action("核对上次变更", () => AccessWork("核对授权", async token =>
                {
                    var result = await access.Reconcile(coordinator, book.Version, reconciliationProgress, token);
                    if (result.Outcome != TaskOutcome.Completed) throw new OperationException(TaskMessage(result));
                })))));
        if (book.BudgetChange is { } change)
            page.Children.Add(Card(Column(Text("服务器策略未确认 · " + change.Id), Action("读取服务器版本", () =>
                AccessWork("核对策略", token => access.Sync(engine, book.Version, change.Id, "read", null, false, token))))));
        var selected = new HashSet<string>();
        page.Children.Add(Fields(Action("续期所选授权", () => RenewSelected(book, selected)), Action("本地加密备份", () => BackupAccess(access))));
        bool Match(Grant g) => accessQuery.Text("State") switch
        {
            "" => true,
            "Attention" => UsageLedger.Status(g, now) is not ("有效" or "服务器限制" or "仅提醒"),
            var state => g.State == state
        };
        DateTimeOffset Earliest(Recipient p) => book.Grants.Where(g => g.Owner == p.Id && Match(g))
            .Select(g => g.Until ?? DateTimeOffset.MaxValue).DefaultIfEmpty(DateTimeOffset.MaxValue).Min();
        foreach (var person in book.People.Where(p => !p.Archived).OrderBy(Earliest).ThenBy(p => p.Alias))
        {
            var grants = book.Grants.Where(g => g.Owner == person.Id && Match(g)).OrderBy(g => g.Until ?? DateTimeOffset.MaxValue).ToArray();
            if (grants.Length == 0 && accessQuery.Text("State") != "") continue;
            if (!(person.Alias + " " + person.Group + " " + person.Tags + " " + string.Join(" ", grants.Select(g =>
                g.Instance + " " + g.Inbound + " " + g.Endpoint + " " + g.Id))).Contains(accessQuery.Text("Text"), StringComparison.OrdinalIgnoreCase)) continue;
            var body = Column(Text(person.Alias + "   " + person.Group + "   " + person.Tags, 18),
                Fields(Action("编辑资料", () => PersonForm(book, person)), Action("分配独立身份", () => Assign(book, person))),
                Fields(Action("生成个人文件", () => PersonalFiles(book, person)), Action("从备份核对与恢复资料", () => RestoreAccess(access, book, person))));
            var metered = book.Grants.Where(g => g.Owner == person.Id && g.Meter != null).ToArray();
            if (metered.Length != 0)
                body.Children.Add(Text("已采集的 " + metered.Length + " 个专用端口 · 累计 ↑ " +
                    metered.Sum(g => g.Meter!.Up) + " ↓ " + metered.Sum(g => g.Meter!.Down) + " B · 不含整机和转发统计", 13, true));
            if (person.Notes != "") body.Children.Add(Text(person.Notes, 13, true));
            foreach (var g in grants)
            {
                var line = Column(Text(g.Instance + " · " + g.Protocol + " · " + g.Endpoint + (g.Exclusive ? " · 专用" : " · 共享监听")),
                    Text("授权 " + g.Id + " · 修订 " + g.Revision + " · " + (g.Until?.ToLocalTime().ToString("g") ?? "无期限") +
                        "\n上次核验 " + g.Verified?.ToLocalTime().ToString("g") + " · " + UsageLedger.Status(g, now), 13, true));
                if (g.State != "Revoked")
                {
                    if (g.Policy == null && !g.Frozen && g.Carry == null)
                    {
                        var select = new CheckBox { Content = "选中续期" };
                        select.Checked += (_, _) => selected.Add(g.Id);
                        select.Unchecked += (_, _) => selected.Remove(g.Id);
                        line.Children.Add(select);
                    }
                    var pause = g.State == "Active";
                    if (!g.Frozen)
                        line.Children.Add(Fields(Action(pause ? "暂停" : "恢复", () => ChangeAccess(book, person, g, pause ? "Pause" : "Resume")),
                            Action("查看资源", () => { OpenInstanceResources(g.Instance); return Task.CompletedTask; })));
                    if (pause) line.Children.Add(Action("轮换凭据", () => ChangeAccess(book, person, g, "Rotate")));
                    if (g.Exclusive && !g.Frozen)
                        line.Children.Add(Action("用量与额度", () => BudgetForm(book, g)));
                    if (g.Policy == null) line.Children.Add(Action("永久撤销", () => ChangeAccess(book, person, g, "Revoke")));
                }
                if (g.Policy == null && book.Ledger.Any(e => e.Grant == g.Id))
                    line.Children.Add(Details("历史用量（已停止计量）", Text(string.Join("\n", book.Ledger.Where(e => e.Grant == g.Id)
                        .OrderByDescending(e => e.At).Select(e => $"{e.At:g} · ↑ {e.Up} ↓ {e.Down} B · {e.Quality} · {e.Note}")))));
                var history = book.Deliveries.Where(r => r.Grants.Contains(g.Id)).OrderByDescending(r => r.At);
                foreach (var r in history.Take(5))
                    line.Children.Add(Text($"{r.At.LocalDateTime:g} · {r.Format} · {r.Status} · {r.Digest[..12]}", 13, true));
                body.Children.Add(Details(g.Protocol + " · " + g.Endpoint + " · " + UsageLedger.Status(g, now), line));
            }
            page.Children.Add(Card(body));
        }
    }

    private async Task PersonForm(AccessBook book, Recipient person)
    {
        var data = new JsonObject { ["Alias"] = person.Alias, ["Group"] = person.Group, ["Tags"] = person.Tags,
            ["Notes"] = person.Notes, ["Archive"] = false };
        var body = Column(Field("别名", data, "Alias"), Fields(Field("分组", data, "Group"), Field("标签", data, "Tags")),
            Field("备注（请勿填写密码或链接）", data, "Notes"));
        if (person.Alias != "") body.Children.Add(Flag("归档此人，保留撤销记录", data, "Archive"));
        if (!await AccessDialog("使用者资料", body, "保存")) return;
        new LocalAccess(store).Edit(book.Version, new(person.Id, data.Text("Alias"), data.Text("Group"), data.Text("Tags"), data.Text("Notes"), data.Flag("Archive")));
        SelectPage("access");
    }

    private async Task RenewSelected(AccessBook book, HashSet<string> selected)
    {
        if (selected.Count == 0) throw new OperationException("请先展开并选中待续期的授权。");
        var data = new JsonObject();
        if (!await AccessDialog("选择新期限", Field("到期时间，留空表示无期限", data, "Date"), "审阅")) return;
        var date = Deadline(data.Text("Date"));
        var rows = selected.Select(book.Find).Select(g => book.Person(g.Owner).Alias + " · " + g.Endpoint +
            "\n" + (g.Until?.ToString("g") ?? "无期限") + " → " + (date?.ToString("g") ?? "无期限"));
        if (!await AccessDialog("批量修改期限，保留暂停状态", Text(string.Join("\n\n", rows)), "确认保存")) return;
        new LocalAccess(store).Renew(book.Version, selected.ToArray(), date);
        SelectPage("access");
    }

    private async Task Assign(AccessBook book, Recipient person)
    {
        var data = new JsonObject();
        var options = store.ListInstances().Where(h => h.Plan["InboundModel"] != null)
            .SelectMany(h => InboundCatalog.Items(h.Plan["InboundModel"]!.AsObject(), "Inbounds")
                .Where(i => i.Flag("Enabled") && i.Text("Protocol") is "Reality" or "AnyTLS")
                .Select(i => (h.RelativePath, Id: i.Text("Id"), Label: h.RelativePath + " · " + i.Text("Name") + " · " + i.Number("Listener.Port")))).ToArray();
        if (options.Length == 0) throw new OperationException("先在实例中配置独立的 Reality 或 AnyTLS 入站。");
        var body = Column(Text("新身份只获准使用选定的直达端点，不附带其他入口或落地。仅中转需求请停止。"),
            Choice("入站", data, "Item", options.Select((o, i) => (i.ToString(), o.Label)), true),
            Choice("地址族", data, "Family", [("IPv4", "IPv4"), ("IPv6", "IPv6")]),
            Field("到期时间，留空无限期", data, "Until"),
            Flag("转为单人专用，将永久替换原有唯一身份", data, "Exclusive"),
            Field("换机时输入已暂停的原固定配额授权 ID，否则留空", data, "Prior"));
        if (!await AccessDialog("分配给 " + person.Alias, body, "审阅")) return;
        if (!int.TryParse(data.Text("Item"), out var index)) throw new OperationException("尚未选择入站。");
        var o = options[index];
        using var review = new LocalAccess(store).Preview(coordinator, book.Version, person.Id, o.RelativePath, o.Id,
            data.Flag("Exclusive") ? "Exclusive" : "Add", family: data.Text("Family"), until: Deadline(data.Text("Until")),
            replaces: data.Text("Prior") == "" ? null : data.Text("Prior"));
        await ReviewAccess(person, review);
    }

    private async Task ChangeAccess(AccessBook book, Recipient person, Grant grant, string action)
    {
        using var review = new LocalAccess(store).Preview(coordinator, book.Version, person.Id, grant.Instance, grant.Inbound, action, grant.Id);
        await ReviewAccess(person, review);
    }

    private async Task ReviewAccess(Recipient person, GrantReview review)
    {
        var g = review.Change.Target;
        var label = review.Change.Action switch
        {
            "Pause" => "暂停", "Resume" => "恢复", "Revoke" => "永久撤销", "Rotate" => "轮换凭据",
            "Exclusive" => "替换原唯一身份并转为专用", _ => "新增独立身份"
        };
        var text = person.Alias + " · " + g.Endpoint + " · " + (g.Until?.ToString("g") ?? "无期限") +
            (g.Carry == null ? "" : "\n待应用剩余额度 " + g.Carry.Limit + " B，禁止旧机恢复") +
            "\n变更会重启受影响的监听，共享该监听的其他连接可能中断。旧文件不能远程删除。\n\n" + review.Operation.Summary;
        if (!await AccessDialog(label, Text(text), "确认执行")) return;
        var progress = new Progress<TaskProgress>(ExecutionProgress);
        await AccessWork(label, async token =>
        {
            var result = await new LocalAccess(store).Apply(coordinator, review, progress, token);
            if (result.Outcome != TaskOutcome.Completed) throw new OperationException(TaskMessage(result));
        });
    }

    private async Task PersonalFiles(AccessBook book, Recipient person)
    {
        var access = new LocalAccess(store);
        var selection = new List<(Grant Grant, CheckBox Box)>();
        var data = new JsonObject();
        var body = Column(Text("请勾选获准直达的线路。文件包含服务器地址、认证凭据和 TLS 参数，请妥善保管。不会发送或上传。"));
        foreach (var g in book.Grants.Where(g => g.Owner == person.Id && g.State == "Active"))
        {
            var box = new CheckBox { Content = g.Protocol + " · " + g.Endpoint + " · " + g.Id[..10] };
            selection.Add((g, box));
            body.Children.Add(box);
        }
        body.Children.Add(Choice("输出格式", data, "Format", [("SingBox", "sing-box 本地文件"), ("Clash", "Mihomo 本地文件"),
            ("SingFragment", "sing-box 节点片段"), ("ClashFragment", "Mihomo 节点片段"), ("Links", "Reality 文本链接"), ("Shadowrocket", "Shadowrocket · Reality 链接")]));
        body.Children.Add(Text("完整文件使用本机 10808 混合端口，默认选择第一条线路。片段需并入现有配置。", 13, true));
        if (!await AccessDialog("交付给 " + person.Alias, body, "选择新文件")) return;
        var format = data.Text("Format");
        var file = await PickFile(true, format is "Links" or "Shadowrocket" ? ".txt" : format.StartsWith("Clash") ? ".yaml" : ".json");
        if (file == null) return;
        var chosen = selection.Where(r => r.Box.IsChecked == true).Select(r => r.Grant).ToArray();
        var review = access.PreviewDelivery(person.Id, chosen.Select(g => g.Id).ToArray(), format, file);
        if (book.Version != review.Version) throw new OperationException("请刷新使用者列表。");
        if (!await AccessDialog("审阅个人交付", Text(person.Alias + " · " + format + "\n" +
            string.Join("\n", chosen.Select(g => g.Id + " · 修订 " + g.Revision + " · 直达 " + g.Endpoint)) +
            "\n" + review.Target + "\nSHA-256 " + review.Receipt.Digest + "\n含可用凭据。保存后外部副本无法撤回。"), "校验并另存")) return;
        await AccessWork("离线交付", token => access.Deliver(review, workbench.CheckPersonal, token));
    }

    private async Task BudgetForm(AccessBook book, Grant g)
    {
        var access = new LocalAccess(store);
        var before = g.Carry ?? g.Policy ?? new Budget(0, 0, "UTC", false, g.Until);
        var data = new JsonObject
        {
            ["Limit"] = before.Limit.ToString(), ["Day"] = before.Day.ToString(), ["Zone"] = before.Zone,
            ["Enforce"] = before.Enforce, ["Date"] = before.Until?.ToString("O") ?? ""
        };
        var m = g.Meter;
        var status = m == null ? "未计量" :
            $"本期用量 {m.Used:N0} B · 累计上行 {m.Up:N0} B / 下行 {m.Down:N0} B\n{m.At.LocalDateTime:g} · {m.Reason} · 修订 {m.Revision} · 序号 {m.Seq}";
        var body = Column(Text(g.Endpoint + "\n" + status),
            Text("按单人专用 TCP 端口统计上下行，包含握手、协议开销与未认证流量。每 10 秒采样，可能超用。提醒不会阻止连接。", 13, true),
            Choice("操作", data, "Action", g.Policy == null ? [("apply", "安装计量并应用")] :
                [("read", "读取服务器实况"), ("apply", "修改策略"), ("remove", "卸载计量和限制，须已暂停")]),
            Fields(Field("额度（字节，0 不限）", data, "Limit"), Field("月重置日，0 为固定总额", data, "Day")),
            Field("时区", data, "Zone"), Field("到期时间，可留空", data, "Date"),
            Flag("启用服务器强制（仅 AnyTLS）", data, "Enforce"), Flag("手动重置本期，保留历史", data, "Reset"));
        var entries = book.Ledger.Where(e => e.Grant == g.Id).OrderByDescending(e => e.At).ToList();
        if (entries.Count > 0)
        {
            var daily = JsonNode.Parse(m?.Daily ?? "{}")!.AsObject();
            foreach (var length in new[] { 7, 10 })
            {
                var groups = daily.OrderByDescending(pair => pair.Key).GroupBy(pair => pair.Key[..length]);
                var lines = groups.Select(group => group.Key +
                    (group.Any(pair => pair.Value![2]!.GetValue<int>() != 0) ? " · 有缺口 " : " · ") +
                    " ↑ " + group.Sum(pair => pair.Value![0]!.GetValue<long>()) +
                    " ↓ " + group.Sum(pair => pair.Value![1]!.GetValue<long>()) + " B");
                body.Children.Add(Details(length == 7 ? "服务器月汇总" : "服务器日明细",
                    Text(daily.Count == 0 ? "尚无日汇总" : string.Join("\n", lines))));
            }
            var changes = entries.Where(e => e.Quality == "人工对账").ToArray();
            if (changes.Length > 0 && m != null) body.Children.Add(Text("本地校正后累计 ↑ " +
                (m.Up + changes.Sum(e => e.Up)) + " ↓ " + (m.Down + changes.Sum(e => e.Down)) + " B"));
            body.Children.Add(Details("最近 30 条采样与调整记录", Text(string.Join("\n", entries.Take(30).Select(e =>
                $"{e.At:g} · {e.Quality} · {e.Note} · ↑ {e.Up} ↓ {e.Down}")))));
        }
        if (m != null)
        {
            body.Children.Add(Details("本地校正或清理", Column(
                Text("人工校正只影响本地对账，不改服务器限额。清理仅移除超过 13 个月的普通采样。"),
                Fields(Field("上行校正 B", data, "Up", "0"), Field("下行校正 B", data, "Down", "0")),
                Field("校正原因，不填则不校正", data, "Reason"), Flag("预览清理旧采样", data, "Prune"))));
        }
        if (!await AccessDialog("配额与对账", body, "继续")) return;
        if (data.Flag("Prune"))
        {
            var cutoff = DateTimeOffset.UtcNow.AddMonths(-13);
            var count = entries.Count(e => e.At < cutoff && e.Note == "");
            if (count == 0) throw new OperationException("没有可清理的旧记录。");
            if (!await AccessDialog("仅清理旧采样", Text($"移除 {g.Id} 在 {cutoff:g} 之前的 {count} 条普通采样，保留基线。"), "清理")) return;
            access.Prune(book.Version, g.Id, cutoff, count);
            SelectPage("access");
            return;
        }
        if (data.Text("Reason") != "")
        {
            if (!long.TryParse(data.Text("Up", "0"), out var up) || !long.TryParse(data.Text("Down", "0"), out var down))
                throw new OperationException("请输入整数字节。");
            if (!await AccessDialog("仅追加本地对账", Text($"↑ {up} B · ↓ {down} B · " + data.Text("Reason")), "追加")) return;
            access.Adjust(book.Version, g.Id, up, down, data.Text("Reason"));
            SelectPage("access");
            return;
        }
        if (!long.TryParse(data.Text("Limit"), out var limit) || !int.TryParse(data.Text("Day"), out var day))
            throw new OperationException("额度和重置日必须为整数。");
        var next = new Budget(limit, day, data.Text("Zone"), data.Flag("Enforce"), Deadline(data.Text("Date")));
        var action = data.Text("Action");
        if (action != "read" && !await AccessDialog("确认服务器变更", Text(g.Instance + " · " + g.Endpoint +
            (action == "remove" ? "\n移除该监听的计量、启动保护和定时器。旧身份将禁止恢复。" :
            $"\n{before.Limit} → {next.Limit} B · 周期日 {day} · {next.Zone} · 期限 {next.Until} · 强制 {next.Enforce} · 重置 {data.Flag("Reset")}" +
            "\n使用 VPS 上的 root、systemd、Python 3 和 nftables，桌面离线仍生效。触发限制后该专用服务会重启并拒绝连接。卸载前须暂停。")), "确认执行")) return;
        await AccessWork("核对服务器计量", token => access.Sync(engine, book.Version, g.Id, action, action == "apply" ? next : null,
            action == "apply" && data.Flag("Reset"), token));
    }

    private async Task BackupAccess(LocalAccess access)
    {
        var file = await PickFile(true, ".maybackup");
        if (file == null) return;
        if (!await AccessDialog("同账户加密备份", Text("包含用户目录、用量、交付摘要、相关实例归档及密文。排除外部交付物和 SSH 私钥。仅限当前 Windows 账户。\n" + file), "保存并核验")) return;
        var review = access.Backup(file);
        Show($"已解密复核 {review.Recipients} 人、{review.Instances} 台实例 · 摘要 {review.Digest}");
    }

    private async Task RestoreAccess(LocalAccess access, AccessBook book, Recipient person)
    {
        var file = await PickFile(false, ".maybackup");
        if (file == null) return;
        var backup = access.Inspect(file);
        var data = new JsonObject();
        var choices = new[] { ("", "仅恢复个人资料") }.Concat(book.Grants.Where(g => g.Owner == person.Id && g.State != "Revoked")
            .Select(g => (g.Id, "补回缺失凭据 · " + g.Endpoint + " · " + g.Id[..10])));
        if (!await AccessDialog("恢复范围 · " + person.Alias, Choice("仅选择一个恢复范围", data, "Scope", choices), "审阅")) return;
        if (data.Text("Scope") is { Length: > 0 } id)
        {
            if (!await AccessDialog("补回单份缺失凭据", Text(book.Find(id).Instance + "\n" + id + "\n核对 SSH 主机和现行入站摘要。仅补缺，不写服务器或还原旧额度。"), "核对并恢复")) return;
            await AccessWork("核对凭据", token => access.RestoreMissingKey(backup, id, book.Version, engine, token));
            return;
        }
        if (!await AccessDialog("恢复选定人员的资料", Text($"{person.Alias} · 备份修订 {backup.Version} · {backup.Digest}\n仅恢复姓名、分组、标签及备注。先核对远端入站。保留当前凭据、限制、撤销和累计用量。"), "核对并恢复")) return;
        var progress = new Progress<TaskProgress>(ExecutionProgress);
        await AccessWork("恢复资料", token => access.RestorePerson(backup, person.Id, book.Version, coordinator, progress, token));
    }
}
