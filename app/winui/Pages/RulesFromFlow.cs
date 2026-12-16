using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
namespace Kat.Native;

internal sealed partial class RulesPage
{
    KatPage? flowOwnerPage;
    internal static async Task AddFromFlow(KatWindow c,JsonObject data)
    {
        if(c.Page is not (ConnectionsPage or LogsPage))throw new InvalidOperationException("请重新打开连接详情。");
        var editor=new RulesPage(c){flowOwnerPage=c.Page,revision=c.Revision};
        editor.ReadLabels();
        try{await editor.CreateFromFlow(data);}finally{editor.flowOwnerPage=null;}
    }
    static string FlowNetwork(JsonObject data)
    {
        string address=data.Str("dest_ip").Trim();
        if(address.Length==0)
        {
            address=data.Str("target").Trim();
            if(address.StartsWith('[')&&address.IndexOf(']') is int end && end>0)address=address[1..end];
            else if(address.Count(ch=>ch==':')==1)address=address.Split(':')[0];
        }
        address=address.Trim('[',']').Split('%')[0];
        if(!IPAddress.TryParse(address,out var ip))return "";
        if(ip.AddressFamily==AddressFamily.InterNetwork && !string.Equals(ip.ToString(),address,StringComparison.Ordinal))return "";
        return ip+(ip.AddressFamily==AddressFamily.InterNetworkV6?"/128":"/32");
    }
    async Task CreateFromFlow(JsonObject data)
    {
        long expected=revision;CheckWrite(expected);
        string host=data.Str("dest_host");if(host.Length==0)host=data.Str("host");
        string suffix=data.Str("domain_suffix");
        var fields=new (string key,string label,string value)[]{("domain_suffix","域名后缀",suffix.Length>0?suffix:host),
            ("domain","完整域名",host),("ip_cidr","IP-CIDR",FlowNetwork(data)),("process_name","进程名",data.Str("process_name"))}
            .Where(x=>!string.IsNullOrWhiteSpace(x.value)).ToArray();
        if(fields.Length==0)throw new InvalidOperationException("这条连接没有可用的域名、IP 或进程名。");
        var sub=ActiveSubscriptions().FirstOrDefault();
        var target=data.Strings("chain").FirstOrDefault(id=>Kernel.Rows("groups").Any(g=>g.Str("name")==id))??"direct";
        var policy=Policies(target,out var read);
        var input=Input("匹配内容",fields[0].value);
        var noResolve=new CheckBox{Content="不解析域名（no-resolve）"};
        int index=0;
        void Choose(int i)
        {
            index=i;input.Text=fields[i].value;noResolve.IsChecked=false;
            noResolve.Visibility=Vis(SupportsNoResolve(fields[i].key));
        }
        var pick=Pick("匹配类型",fields.Select(x=>x.label),0,Choose);Choose(0);
        var position=Pick("位置",["规则列表最前","MATCH 之前"],0);
        var form=Col(12,Split(Col(6,Txt("类型",13,true),pick),Col(6,Txt("策略",13,true),policy),1,1,410),
            Col(6,Txt("匹配内容",13,true),input),noResolve,Col(6,Txt("位置",13,true),position));
        if(sub!=null)form.Children.Add(Note("保存为活动订阅的本地覆盖，不修改远端规则。"));
        await Dialog("从连接生成规则",form,"保存",save:async()=>{
            CheckWrite(expected);var field=fields[index].key;var value=input.Text.Trim();Validate(field,value);
            var name=read();var rule=new JsonObject{[field]=value,[name is "direct" or "reject"?"action":"outbound"]=name};
            if(SupportsNoResolve(field)&&noResolve.IsChecked==true)rule["no_resolve"]=true;
            bool top=position.SelectedIndex==0;
            if(sub!=null)
            {
                ReadRules(); CheckOwnership(rule,true);
                await Subscription(expected,sub.Str("id"),new JsonObject{["add_rule"]=rule,["rule_position"]=top?"top":"end"});
            }
            else await C.Edit(doc=>{var list=MutableRules(doc);list.Insert(top?0:list.Count,rule);},expected);
        });
    }
}
