import {durationMS} from './settings';
import type {SniffSettings} from './types';

export type SniffField='tcp_ports'|'udp_ports'|'timeout';
export type SkipDomainMode='default'|'custom';

export const DEFAULT_SKIP_DOMAINS=['+.push.apple.com','Mijia Cloud','+.io.mi.com','+.cloudflare-ech.com'] as const;

const utf8Encoder=new TextEncoder();

function hasLoneSurrogate(s:string):boolean {
 for(let i=0;i<s.length;i++){
  const c=s.charCodeAt(i);
  if(c>=0xd800&&c<=0xdbff){
   const next=s.charCodeAt(++i);
   if(!(next>=0xdc00&&next<=0xdfff))return true;
  }else if(c>=0xdc00&&c<=0xdfff){
   return true;
  }
 }
 return false;
}

// Matches route.ParsePorts: 1..65535, ascending ranges, comma/slash lists, <=64 entries/1024 bytes.
function sniffPortsError(value:string):string {
 if(value===''||value==='none')return '';
 const entries=value.replaceAll('/',',').split(',');
 const valid=value.length<=1024&&entries.length<=64&&entries.every(s=>{
  const m=/^(\d{1,5})(?:-(\d{1,5}))?$/.exec(s);if(!m)return false;
  const lo=Number(m[1]),hi=Number(m[2]??m[1]);return lo>=1&&hi>=lo&&hi<=65535;
 });
 return valid?'':'请输入 1–65535 端口、升序范围或 none';
}

export function sniffTimeoutInput(value?:string):string {
 if(value===undefined)return '';const ms=value==='0'?0:durationMS(value);return ms===0?'':String(ms);
}

export function sniffInputError(field:SniffField,value:string):string {
 if(field!=='timeout')return sniffPortsError(value);
 return value===''||Number.isFinite(Number(value))&&Number(value)>=1&&Number(value)<=2000?'':'等待首包须为 1–2000 毫秒';
}

export function parseSkipDomainInput(raw:string,mode:SkipDomainMode='custom'):string[]|undefined {
 if(mode==='default')return undefined;
 return raw.split(',').map(s=>s.trim()).filter(Boolean);
}

// Aligned with Go kernel.ValidateSkipDomains: <=128 entries, valid UTF-8,
// no C0/C1 control chars (unicode.IsControl), 1..253 UTF-8 bytes after trim,
// and non-empty/non-whitespace suffix body after stripping +./*./. and trailing dots.
export function skipDomainError(items:string[]|undefined|null):string {
 if(items===undefined||items===null)return '';
 if(!Array.isArray(items))return '跳过列表格式无效';
 if(items.length>128)return '跳过列表最多 128 项';
 for(const raw of items){
  if(typeof raw!=='string'||hasLoneSurrogate(raw))return '每项须为有效 UTF-8 文本';
  if(/[\u0000-\u001f\u007f-\u009f]/.test(raw))return '每项须为 1–253 字节且不含控制字符';
  const s=raw.trim();
  const byteLen=utf8Encoder.encode(s).length;
  if(byteLen<1||byteLen>253)return '每项须为 1–253 字节且不含控制字符';
  const suffixRest=s.startsWith('+.')||s.startsWith('*.')?s.slice(2):s.startsWith('.')?s.slice(1):null;
  if(suffixRest!==null&&suffixRest.replace(/\.+$/,'').trim().length===0)return '后缀规则不能为空';
 }
 return '';
}

export function shouldBlurOnSniffKeyDown(event:{key:string;isComposing?:boolean;keyCode?:number}):boolean {
 return event.key==='Enter'&&!event.isComposing&&event.keyCode!==229;
}

export function canClearDnsCache(running:boolean,busy:{has(key:string):boolean}):boolean {
 return running&&!busy.has('dns-clear');
}

export function patchSniff(cur:SniffSettings|undefined,patch:Partial<SniffSettings>):SniffSettings {
 const safeCur=cur&&typeof cur==='object'&&!Array.isArray(cur)
  ?{...cur,...(cur.skip_domain===undefined||cur.skip_domain===null?{skip_domain:undefined}:{skip_domain:Array.isArray(cur.skip_domain)?cur.skip_domain.filter((v):v is string=>typeof v==='string'):[]})}
  :undefined;
 const next:SniffSettings={enabled:true,override_destination:true,...safeCur,...patch};
 if(next.skip_domain!==undefined){
  if((next.skip_domain as unknown)===null){
   delete next.skip_domain;
  }else{
   next.skip_domain=Array.isArray(next.skip_domain)?next.skip_domain.filter((v):v is string=>typeof v==='string'):[];
  }
 }
 for(const k of ['tcp_ports','udp_ports','timeout','skip_domain'] as const)if(next[k]===undefined)delete next[k];
 return next;
}

// One in-flight batch and at most one newer value per field. The queue lives
// with the client, not the settings page. Explicit undefined means remove.
export function createSniffWrites(
  saved: () => SniffSettings,
  blocked: () => boolean,
  write: (patch: Partial<SniffSettings>, onError: (e: unknown) => void) => Promise<boolean>,
  report: (e: unknown) => void,
  changed: () => void,
) {
  type Entry = { value: unknown; done: Promise<boolean>; finish: (ok: boolean) => void };
  let pending = new Map<keyof SniffSettings, Entry>();
  let active = new Map<keyof SniffSettings, Entry>();
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  const projected = (): Partial<SniffSettings> =>
    Object.fromEntries([...active, ...pending].map(([key, entry]) => [key, entry.value]));
  const flush = async () => {
    if (active.size || !pending.size || blocked()) return;
    const batch = active = pending;
    pending = new Map();
    let ok = false;
    let failure: unknown;
    try {
      ok = await write(projected(), e => { failure = e; });
    } catch (e) {
      failure = e;
    } finally {
      active = new Map();
      if (!ok) report(failure ?? '嗅探设置未保存，请稍后重试');
      for (const entry of batch.values()) entry.finish(ok);
      changed();
      void flush();
    }
  };
  // Repeating the latest unconfirmed value shares its result. Only without one
  // is the saved value authoritative, so a failed write never looks saved.
  const set = <K extends keyof SniffSettings>(key: K, value: SniffSettings[K]): Promise<boolean> => {
    const latest = pending.get(key) ?? active.get(key);
    if (latest ? same(latest.value, value) : same(saved()[key], value)) return latest?.done ?? Promise.resolve(true);
    pending.get(key)?.finish(false);
    let finish!: Entry['finish'];
    const done = new Promise<boolean>(resolve => { finish = resolve; });
    pending.set(key, { value, done, finish });
    changed();
    void flush();
    return done;
  };
  return { set, projected, flush };
}
