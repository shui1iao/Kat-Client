using Microsoft.UI.Xaml.Controls;
using System.Text.Json.Nodes;
namespace Kat.Native;

internal sealed partial class KatWindow
{
    string pendingUpdate="",updateFailure="";
    long nextUpdateRead,acceptedAt;
    bool updateReading,updateAgain,proposalModal;
    internal async Task UpdateOperation(string command,object? args=null)
    {
        if(updateCommand||choosingUpdate||quitting||appRestarting||handoffAccepted||updating&&command!="update_recover")
            throw new InvalidOperationException("正在进行软件更新交接，请稍候。");
        if(command is "update_recover" or "update_install")
        {
            if(Portable||DraftOpen||dialogOpen||Operating||uncertain||backgroundUpdating)
                throw new InvalidOperationException("请先完成操作并保存配置，再使用签名安装版继续。");
            Remember();
        }
        updateCommand=true;SyncControls();
        try{await Host(command,args);}
        finally{updateCommand=false;SyncControls();_=Guard(CheckUpdate);}
    }
    async Task RecoverShutdown()
    {
        if(!updating||Portable||updateFailure.Length==0||!await Ask("重试恢复？","尝试恢复上次更新中断前的内核和网络状态。","重试恢复"))return;
        var view=await Host("update_state");
        if(!view.Flag("preparing")||view.Str("error").Length==0)throw new InvalidOperationException("恢复状态已变化，请重新核对。");
        await UpdateOperation("update_recover");
    }
    async Task CheckUpdate()
    {
        if(closing||initial)return;
        if(updateReading){updateAgain=true;return;}
        updateReading=true;nextUpdateRead=Environment.TickCount64+10000;
        try
        {
            var view=await Host("update_state") as JsonObject??throw new InvalidOperationException("无法读取更新状态。");
            if(closing)return;
            bool wasLeaving=Leaving;
            updating=view.Flag("preparing");updateFailure=view.Str("error");
            // answer() consumes the nonce just before the host takes its shutdown
            // lock. Do not re-enable edits in that short intermediate state.
            if(updating||updateFailure.Length>0||Environment.TickCount64-acceptedAt>10000)handoffAccepted=false;
            var confirmation=view.Get("confirmation");
            var offer=view.Rows("rows").FirstOrDefault(r=>r.Str("offer").Length>0&&r.Str("latest").Length>0&&r.Str("latest")!=r.Str("current"));
            updateAvailable=offer!=null;
            bool pending=confirmation.Flag("pending");
            updateNotice.IsOpen=!Leaving&&(pending||view.Flag("notice")&&offer!=null);
            updateNotice.Severity=pending?InfoBarSeverity.Warning:InfoBarSeverity.Informational;
            updateNotice.Message=pending?confirmation.Str("message","需要确认安装或恢复网络，请查看更新与诊断。"):$"{(offer.Str("kind")=="core"?"内核":"Kat")} {offer.Str("latest")} 可更新。";
            var proposal=view.Get("proposal");var nonce=proposal.Str("nonce");
            nextUpdateRead=Environment.TickCount64+(updating||handoffAccepted||nonce.Length>0?2000:30000);
            SyncControls();
            if(wasLeaving&&!Leaving)_=Guard(RefreshNow);
            if(proposalModal&&nonce!=pendingUpdate)modal?.Hide();
            if(nonce.Length>0&&!choosingUpdate&&!handoffAccepted)_=Guard(()=>ChooseUpdate(view,nonce));
        }
        finally{updateReading=false;if(updateAgain&&!closing){updateAgain=false;_=Guard(CheckUpdate);}}
    }
    async Task ChooseUpdate(JsonObject view,string nonce)
    {
        var proposal=view.Get("proposal");var kind=proposal.Str("kind");var version=proposal.Str("version");
        var title=kind switch {"rollback"=>"恢复上次客户端版本", "rollback-core"=>"恢复上次内核版本", "core"=>"更新内核", "client"=>"更新 Kat", "uninstall"=>"卸载 Kat", _=>""};
        bool CanChoose()=>!Portable&&!DraftOpen&&!dialogOpen&&!Leaving&&!writing&&!networking&&!restarting&&!savingDesktop&&!uncertain&&!fileDialog&&!backgroundUpdating;
        bool valid=nonce.Length==64&&nonce.All(char.IsAsciiHexDigitLower)&&title.Length>0&&version.Length<=96&&!version.Any(char.IsControl)&&proposal.Get("version")?.GetValueKind()==System.Text.Json.JsonValueKind.String;
        bool accepted=false;
        pendingUpdate=nonce;choosingUpdate=true;SyncControls();
        try
        {
            try
            {
                if(!Awake)await ShowWindow(true);
                if(valid&&CanChoose())
                {
                    var before=view.Rows("rows").FirstOrDefault(r=>r.Str("kind")==kind).Str("current","—");
                    var action=kind=="uninstall"?"卸载程序请求正常关闭 Kat。":kind.StartsWith("rollback",StringComparison.Ordinal)?"恢复本次更新前的程序版本。":version.Length==0?"请在安装程序中核对目标版本。":$"版本 {before} → {version}。";
                    bool confirmed;
                    proposalModal=true;
                    try{confirmed=await Ask(title,action+"继续将中断代理连接，保存状态并关闭当前会话。仅在你已确认此请求时继续。",kind=="uninstall"?"确认退出并卸载":"确认并继续");}
                    finally{proposalModal=false;}
                    if(confirmed&&CanChoose())
                    {
                        var latest=await Host("update_state");
                        accepted=CanChoose()&&!latest.Flag("preparing")&&JsonNode.DeepEquals(proposal,latest.Get("proposal"));
                        if(!accepted)Notify("安装请求已变化，未同意交接。",true);
                    }
                }
                else Notify(valid?"请先完成当前操作并保存配置，再重新发起安装。":"无法核对安装请求，已拒绝交接。",true);
            }
            finally
            {
                // Closing the dialog, a busy editor, a stale proposal and a UI
                // error are all refusals, never implicit approvals.
                if(!closing)
                {
                    if(accepted){Remember();acceptedAt=Environment.TickCount64;handoffAccepted=true;SyncControls();}
                    try{await Host("update_handoff_reply",new{nonce,accepted});}
                    catch{handoffAccepted=false;throw;}
                }
            }
        }
        finally{pendingUpdate="";choosingUpdate=false;SyncControls();nextUpdateRead=Environment.TickCount64+2000;}
    }
}
