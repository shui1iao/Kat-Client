#!/usr/bin/env python3
"""Portable completion-page/name policy checks, plus the full NSIS runner compile.
No Windows install, shortcut or launch is executed by this test.
"""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,subprocess,tempfile,unittest
R=Path(__file__).resolve().parents[3];S=R/'app/src-tauri'
n=(S/'scripts/Kat-Setup.nsi').read_text();b=(S/'src/windows/setup_bridge.rs').read_text();links=(S/'src/windows/shortcuts.rs').read_text();loc=(S/'src/windows/install_location.rs').read_text()
class Finish(unittest.TestCase):
 def test_visible_name_and_fixed_internal_identity(self):
  self.assertIn('Name "Kat"',n);self.assertIn('InstallDir "$PROGRAMFILES64\\Kat"',n)
  c=json.loads((S/'tauri.conf.json').read_text());self.assertEqual(c['productName'],'Kat');self.assertEqual(c['identifier'],'app.kat.client');self.assertEqual(c['app']['windows'][0]['title'],'Kat')
  self.assertIn('SOFTWARE\\Kat Client Installation',loc);self.assertIn('.join("Kat Client").join("Runtime")',loc)
  self.assertIn('"KatClientNetwork"',(S/'src/windows/scm.rs').read_text());self.assertIn('Uninstall\\Kat Client',(S/'src/windows/installed_app.rs').read_text())
 def test_gui_does_not_launch_until_explicit_finish_run(self):
  self.assertNotIn('!define MUI_FINISHPAGE_RUN_NOTCHECKED',n);self.assertIn('MUI_FINISHPAGE_RUN_TEXT "立即运行 Kat"',n)
  self.assertIn('MUI_FINISHPAGE_RUN_FUNCTION FinishRun',n);self.assertIn('if uninstall||deferred{return Ok(());}',b)
  self.assertLess(b.index('if uninstall||deferred{return Ok(());}'),b.index('let mut pending=installed_handoff::prepare().map_err'))
  self.assertIn('--setup-run',n);self.assertIn('args==["--setup-run"]',b)
 def test_desktop_new_default_and_upgrade_preserved(self):
  self.assertIn('MUI_FINISHPAGE_SHOWREADME_TEXT "创建桌面快捷方式"',n);self.assertIn('MUI_PAGE_CUSTOMFUNCTION_SHOW FinishShow',n)
  self.assertIn('StrCmp $DesktopDefault "0"',n);self.assertIn('${BST_UNCHECKED}',n)
  self.assertIn('new_install||desktop.join("Kat.lnk").exists()||desktop.join("Kat Client.lnk").exists()',links)
  self.assertIn('--setup-shortcuts "$INSTDIR" "$DesktopChoice"',n);self.assertIn('crate::install_location::select(root.to_str(),&args[1])?',b)
 def test_links_rename_deduplicate_without_touching_foreign(self):
  self.assertIn('for name in ["Kat.lnk","Kat Client.lnk"]',links)
  self.assertIn('uninstall||name=="Kat Client.lnk"||(index==0&&!desktop)',links)
  for guard in ['ordinary_link(&before)','security::same_path(&v.target,&exe)','std::fs::read(&p).ok().as_ref()!=Some(&before)','pending.record(p,Some(before),None)','foreign=true;continue;']:
   self.assertIn(guard,links)
  self.assertIn('pending.rollback()',links);self.assertIn('index==0&&!desktop',links) # menu index 1 always written
 def test_upgrade_no_move_and_silent_never_launches(self):
  self.assertIn('StrCmp $Existing "update"',n);self.assertIn('crate::install_location::select(p.to_str(),r)?',b)
  install=n.split('Section "安装 Kat"',1)[1].split('SectionEnd',1)[0]
  self.assertIn('--defer-launch',install);self.assertEqual(install.count('--setup-install'),1)
  self.assertNotIn('IfSilent',install)
 def test_app_update_is_silent_only_for_kat_and_reopens(self):
  init=n.split('Function .onInit',1)[1].split('FunctionEnd',1)[0]
  self.assertLess(init.index('IfSilent 0 init_done'),init.index('"/KATUPDATE"'));self.assertLess(init.index('"/KATUPDATE"'),init.index('Call SetupGUIInit'))
  self.assertLess(init.index('Call SetupGUIInit'),init.index('StrCmp $Existing "update" init_done'));self.assertIn('Quit',init)
  done=n.split('Function .onInstSuccess',1)[1].split('FunctionEnd',1)[0]
  self.assertIn('StrCmp $AppUpdate 1 0 +2',done);self.assertIn('Call FinishRun',done)
  self.assertEqual(n.count('StrCpy $AppUpdate 1'),1) # nothing but the explicit switch turns it on
  self.assertIn('.args(["/S", "/KATUPDATE"])',(S/'src/desktop_update.rs').read_text())
 def test_service_visible_name_rollback(self):
  i=re.sub(r"\s+", "", (S/'src/windows/installer.rs').read_text());u=(S/'src/windows/update_install.rs').read_text();self.assertIn('wide("Kat").as_ptr(),SERVICE_ALL_ACCESS',i);self.assertIn('scm::set_display_name(&self.service,"Kat")?',i);self.assertIn('scm::display_name(&old)?',i);self.assertIn('if let Some(n)=&self.old_display_name{scm::set_display_name(&service,n)?;}',u)
 def test_mui_leave_applies_both_states_before_run(self):
  mui=(Path(os.environ.get('NSISDIR', '/usr/share/nsis'))/'Contrib/Modern UI 2/Pages/Finish.nsh').read_text()
  leave=mui.split('Function "${LEAVE}"',1)[1];self.assertLess(leave.index('MUI_PAGE_FUNCTION_CUSTOM LEAVE'),leave.index('MUI_FINISHPAGE_RUN'))
  self.assertIn('MUI_PAGE_CUSTOMFUNCTION_LEAVE FinishLeave',n);self.assertIn('${NSD_GetState} $mui.FinishPage.ShowReadme $DesktopChoice',n)
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--compile-runner',action='store_true');parser.add_argument('--payload',type=Path);parser.add_argument('--output',type=Path);parser.add_argument('--nsis-debs',type=Path);args=parser.parse_args()
 result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Finish));assert result.wasSuccessful()
 if args.compile_runner:
  if not (args.payload and args.output and args.nsis_debs):parser.error('full compile requires --payload (signed v2), --output and --nsis-debs')
  subprocess.run(['python3',str(S/'scripts/build-setup.py'),'pack','--payload',str(args.payload),'--output',str(args.output),'--nsis-debs',str(args.nsis_debs)],check=True)
