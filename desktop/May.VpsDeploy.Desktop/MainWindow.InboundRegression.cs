using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsDeploy.Core;

namespace May.VpsDeploy.Desktop;

public sealed partial class MainWindow
{
    private async Task<JsonObject> InboundRegression(string output)
    {
        if(!File.Exists(paths.Resolve("qa-ui-review.fixture.json"))||!ArchiveStore.ReadJson(paths.Resolve("qa-ui-review.fixture.json")).Flag("synthetic_only"))throw new OperationException("入站界面回归只允许合成归档。");
        static void Require(bool ok,string message){if(!ok)throw new OperationException(message);}
        async Task<ContentDialog> Dialog(ContentDialog? old=null){for(var i=0;i<120;i++){await Task.Delay(25);if(activeTestDialog!=null&&activeTestDialog!=old){activeTestDialog.UpdateLayout();if(Find<Button>(activeTestDialog).Any(b=>b.Name=="PrimaryButton")){await Task.Delay(150);return activeTestDialog;}}}throw new OperationException("未收到独立入站界面。");}
        static ComboBox Pick(ContentDialog form,string tag)=>Find<ComboBox>(form).Single(b=>b.Tag as string=="Inbounds."+tag);
        static TextBox Input(ContentDialog form,string tag)=>Find<TextBox>(form).Single(t=>t.Tag as string=="Inbounds."+tag);
        async Task Select(ContentDialog form,string tag,string value){var box=Pick(form,tag);var index=box.Items.Cast<ComboBoxItem>().ToList().FindIndex(i=>i.Tag as string==value);Require(index>=0,"资源选项丢失："+tag);await RegressionSelect(box,index);await Task.Delay(50);}
        Task Invoke(ContentDialog form,string tag)=>RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="Inbounds."+tag));
        var previous=selectedInstance;var oldScheme=scheme;var oldSize=AppWindow.Size;var template=store.ListInstances().First();var plan=template.Plan.DeepClone().AsObject();plan["Provider"]="Example";plan["Instance"]="Round13-"+Guid.NewGuid().ToString("N")[..8];plan.Remove("TcpChain");plan.Remove("InboundModel");plan.Put("Import.Status",JsonValue.Create("Completed"));
        var relative=plan.Text("Provider")+"/"+plan.Text("Instance")+"/May-VPS-Manager";var directory=paths.Instance(relative);plan.Put("Paths.Archive",JsonValue.Create(directory));var model=InboundCatalog.Empty();var credentials=InboundCatalog.EmptyCredentials();var a=InboundCatalog.AddInbound(model,credentials,"Shadowsocks2022");var b=InboundCatalog.AddInbound(model,credentials,"Shadowsocks2022");a["Name"]="入站 A";b["Name"]="入站 B";b["UserIds"]=a["UserIds"]!.DeepClone();plan["InboundModel"]=model.DeepClone();
        var alternative=InboundCatalog.AddDirect(model,"备用直连去向");plan["InboundModel"]=model.DeepClone();
        var payload=InboundRendering.Payload(store,plan,model,credentials);var evidence=new JsonObject();foreach(var n in InboundRendering.Nodes(store,relative,plan,model,credentials)){var id=n.Text("InboundOrigin.InboundId");evidence[id]=new JsonObject{["Status"]="Passed",["Items"]=new JsonArray(new JsonObject{["UserId"]=n.Text("InboundOrigin.UserId"),["Family"]=n.Text("InboundOrigin.Family"),["ConnectionFingerprint"]=ClientNodeImport.ConnectionFingerprint(n),["Status"]="Passed"})};}
        var runtime=new JsonObject();foreach(var i in InboundCatalog.Items(model,"Inbounds"))runtime[i.Text("Id")]=new JsonObject{["Enabled"]=true,["Active"]=true};
        var state=new JsonObject{["Engine"]="dotnet-v1",["Inbounds"]=new JsonObject{["RemoteHash"]=new string('a',64),["ModelFingerprint"]=ArchiveStore.Fingerprint(model),["Core"]=payload["Core"]!.DeepClone(),["Bindings"]=payload["Bindings"]!.DeepClone(),["Runtime"]=runtime,["ValidationById"]=evidence}};
        var planFile=SafePath.Resolve(directory,"deployment-plan.json");ArchiveStore.WriteJson(planFile,plan);ArchiveStore.WriteJson(SafePath.Resolve(directory,"deployment-state.json"),state);store.WriteSecret(SafePath.Resolve(directory,"secrets.dotnet.private.json"),new JsonObject{["Inbounds"]=credentials.DeepClone()});var history=new TaskHistory(store).Read().Count;Task? pending=null;
        try
        {
            var scale=shell.XamlRoot?.RasterizationScale??1;AppWindow.Resize(new((int)(1000*scale),(int)(720*scale)));selectedInstance=relative;SelectPage("instances");Require(Find<Button>(shell).Any(x=>x.Content as string=="管理入站"),"实例页没有管理入站入口。");
            pending=InboundsSheet(relative,plan);var form=await Dialog();Require(Input(form,"Port").Text==a.Number("Listener.Port").ToString()&&Pick(form,"Resource").Items.Count==2,"多入站身份未分别展示。");
            await RegressionFill(Input(form,"Name"),"草稿入站 A");await Select(form,"Resource",b.Text("Id"));await RegressionFill(Input(form,"Port"),a.Number("Listener.Port").ToString());await RegressionPress(form,"PrimaryButton");await Task.Delay(100);Require(activeTestDialog==form&&Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Contains("端口"),"重复监听端口未保留表单报错。");await RegressionFill(Input(form,"Port"),b.Number("Listener.Port").ToString());
            await Select(form,"Group","Users");await Select(form,"Resource",a.Strings("UserIds")[0]);Require(Find<TextBlock>(form).Any(t=>t.Text.Contains("草稿入站 A")&&t.Text.Contains("入站 B")),"共享用户未显示所有引用入站。");await Invoke(form,"Remove");Require(Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Contains("引用"),"仍被引用的用户可直接删除。");await Invoke(form,"RotateUser");var secret=Find<PasswordBox>(form).Single(p=>p.Tag as string=="Inbounds.UserCredential").Password;Require(secret.Length>10,"轮换凭据没有更新受保护输入框。");
            await Select(form,"Group","Outbounds");await Invoke(form,"Remove");Require(Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Contains("引用"),"仍被引用的出站可直接删除。");
            await Select(form,"Group","Certificates");Require(Input(form,"ImportCertificate").AcceptsReturn&&Find<PasswordBox>(form).Any(p=>p.Tag as string=="Inbounds.ImportKey"),"证书链或受保护私钥输入缺失。");await Invoke(form,"AddCertificate");Require(Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Length>0,"无效证书未在表单中拦截。");
            await Select(form,"Group","Inbounds");await Select(form,"Resource",a.Text("Id"));Require(Input(form,"Name").Text=="草稿入站 A","跨类别查看丢失入站草稿。");await Capture(SafePath.Resolve(output,"inbounds-form.png"),form);
            async Task PolicyChoice(string tag,string value){var box=Find<ComboBox>(form).Single(c=>c.Tag as string==tag);var n=box.Items.Cast<ComboBoxItem>().ToList().FindIndex(i=>i.Tag as string==value);Require(n>=0,"策略选项缺失："+tag);await RegressionSelect(box,n);await Task.Delay(70);}
            Find<Expander>(form).Single(e=>(e.Header as string)?.StartsWith("应用协议分流例外",StringComparison.Ordinal)==true).IsExpanded=true;form.UpdateLayout();await Task.Delay(100);
            await RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="ServerRules.Add"));await PolicyChoice("ServerRules.Kind.0","RuleSet");
            var campus=ServerRuleSets.Builtins(paths).Single(s=>s.Text("Id")=="campus-academic-cn");await PolicyChoice("ServerRules.RuleSet.0",ServerRuleSets.Digest(campus));await PolicyChoice("ServerRules.Action.0","Hop:"+alternative.Text("Id"));
            await RegressionFill(Find<TextBox>(form).Single(t=>t.Tag as string=="ServerRules.TestDestination"),"sysu.co.cnki.net");await RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="ServerRules.Test"));Require(Find<TextBlock>(form).Any(t=>t.Text.Contains("试算去向")&&t.Text.Contains("备用直连去向")),"独立入站未按分类固定版本试算去向。");
            await PolicyChoice("ServerRules.Network.0","UDP");await RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="ServerRules.Test"));
            Require(Find<TextBlock>(form).Any(t=>t.Text.StartsWith("TCP 试算去向：默认去向",StringComparison.Ordinal)),"UDP 规则误改 TCP 试算结果。");
            await PolicyChoice("ServerRules.TestNetwork","udp");await RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="ServerRules.Test"));
            Require(Find<TextBlock>(form).Any(t=>t.Text.StartsWith("UDP 试算去向：指定落地",StringComparison.Ordinal)&&t.Text.Contains("备用直连去向")),"UDP 试算没有使用指定分类去向。");
            await Select(form,"Group","Outbounds");await Select(form,"Resource",alternative.Text("Id"));await Invoke(form,"Remove");Require(Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Contains("引用"),"仅被例外引用的出站可以删除。");
            await Select(form,"Group","Inbounds");await Select(form,"Resource",a.Text("Id"));Require(Find<ComboBox>(form).Any(c=>c.Tag as string=="ServerRules.RuleSet.0"&&(c.SelectedItem as ComboBoxItem)?.Tag as string==ServerRuleSets.Digest(campus)),"切换资源丢失已选分类版本。");
            await RegressionInvoke(Find<Button>(form).Single(b=>b.Tag as string=="ServerRules.Add"));await PolicyChoice("ServerRules.Kind.1","Cidr");await RegressionFill(Find<TextBox>(form).Single(t=>t.Tag as string=="ServerRules.Value.1"),"invalid network");await RegressionPress(form,"PrimaryButton");await Task.Delay(100);Require(activeTestDialog==form&&Find<TextBlock>(form).Single(t=>t.Tag as string=="Inbounds.Error").Text.Length>0,"无效策略未在本地审阅前阻止。");
            await RegressionFill(Find<TextBox>(form).Single(t=>t.Tag as string=="ServerRules.Value.1"),"203.0.113.0/24");await PolicyChoice("ServerRules.Action.1","Reject");await PolicyChoice("ServerRules.Network.1","Both");
            Require((Find<ComboBox>(form).Single(c=>c.Tag as string=="ServerRules.Network.0").SelectedItem as ComboBoxItem)?.Tag as string=="UDP","切换资源丢失 UDP 协议选择。");
            Find<ComboBox>(form).Single(c=>c.Tag as string=="ServerRules.Kind.0").StartBringIntoView(new BringIntoViewOptions{VerticalAlignmentRatio=0,AnimationDesired=false});await Task.Delay(100);await Capture(SafePath.Resolve(output,"inbound-policy-form.png"),form);
            await RegressionPress(form,"PrimaryButton");var review=await Dialog(form);var text=string.Join("\n",Find<TextBlock>(review).Select(t=>t.Text));Require(text.Contains("草稿入站 A")&&text.Contains("入站 B")&&text.Contains("本次影响")&&!text.Contains(secret),"审阅遗漏共享影响或泄露凭据。");await Capture(SafePath.Resolve(output,"inbounds-review.png"),review);await RegressionPress(review,"CloseButton");await pending;
            Require(text.Contains("应用协议分流")&&text.Contains("UDP")&&text.Contains("1.0.0")&&text.Contains("备用直连去向"),"策略审阅缺少版本、去向或 TCP／UDP 范围。");
            Require(new TaskHistory(store).Read().Count==history&&ArchiveStore.Fingerprint(ArchiveStore.ReadJson(planFile))==ArchiveStore.Fingerprint(plan),"取消审阅仍保存模型或创建远端任务。");
            pending=InboundsSheet(relative,plan);form=await Dialog();await Select(form,"Action","Check");Require(!Find<Button>(form).Any(x=>x.Tag as string=="Inbounds.Add"),"只读检查仍显示可编辑草稿。");await RegressionPress(form,"PrimaryButton");review=await Dialog(form);Require(Find<TextBlock>(review).Any(t=>t.Text.Contains("只读检查")),"只读审阅类型不正确。");await RegressionPress(review,"CloseButton");await pending;
            scheme=ClientSchemes.New(paths);pending=AddInboundClientNodes();form=await Dialog();var boxes=Find<CheckBox>(form).Where(b=>b.Tag as string=="ClientInbounds.Choice"&&b.IsEnabled).ToArray();Require(boxes.Length==2,"已验收的独立入站未进入客户端选择器。");boxes[0].IsChecked=true;await RegressionPress(form,"PrimaryButton");await pending;Require(scheme["Nodes"]!.AsArray().Count==1&&scheme["Nodes"]![0]!["InboundOrigin"]!=null,"客户端添加丢失稳定来源。");
            var operation=new OperationRequest(OperationKind.Inbounds,relative,InboundCatalog.Options(state,"Apply",model,credentials));ShowExecution(operation);Require(executionRows.Count==5&&heading.Text.Contains("入站"),"入站执行阶段未完整展示。");await Capture(SafePath.Resolve(output,"inbounds-progress.png"),page);
            Require(new TaskHistory(store).Read().Count==history&&taskCancellation==null,"界面回归触发了远端操作。");
            return new JsonObject{["entry"]=true,["stable_selection"]=true,["listener_collision"]=true,["shared_user_references"]=true,["referenced_delete_blocked"]=true,["masked_credentials"]=true,["outbound_delete_blocked"]=true,["certificate_input"]=true,["invalid_certificate"]=true,["draft_preserved"]=true,["affected_scope_review"]=true,["no_secret_in_review"]=true,["cancel_no_task"]=true,["read_only_check"]=true,["client_source_chooser"]=true,["client_origin_preserved"]=true,["five_stages"]=true,["policy_category_preview"]=true,["policy_reference_delete_blocked"]=true,["policy_pinned_version_preserved"]=true,["policy_invalid_network_blocked"]=true,["policy_review_tcp_udp_scope"]=true,["policy_cancel_no_write"]=true};
        }
        finally
        {
            if(activeTestDialog!=null){activeTestDialog.Hide();await Task.Delay(100);}if(pending!=null)try{await pending.WaitAsync(TimeSpan.FromSeconds(3));}catch(OperationException){}
            plan.Remove("InboundModel");ArchiveStore.WriteJson(planFile,plan);var deletion=new InstanceDeletion(store);deletion.Delete(deletion.Review(relative));credentials.Clear();payload["Configurations"]!.AsObject().Clear();ClearExecution();scheme=oldScheme;selectedInstance=previous;AppWindow.Resize(oldSize);SelectPage("instances");
        }
    }
}
