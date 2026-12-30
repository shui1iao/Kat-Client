import { useState, type ReactNode } from 'react';
import { groupTypeLabel } from '../client/groupDisplay';
import { localChanges, object, restoreField, restoreGroup, type FieldChange, type RuleChange } from '../client/localChanges';
import { putEntity, validateGraph } from '../client/operations';
import { policyColor, ruleType } from '../client/presentation';
import { simpleMatch, targetOf } from '../client/rules';
import type { Group, SourceObject } from '../client/types';
import type { Commit } from '../client/session';
import type { Client } from '../client/useClient';
import { ConfirmModal } from './Confirm';
import { Modal } from './Editors';
import { GroupIcon } from './GroupIcon';
import { Icon } from './Icon';
import { BarTool } from './PageBar';
import { KTag, PolicyPill, RuleTag } from './labels';
import { tip } from './Tooltip';
import { Empty, IconButton, Segmented, SettingSwitch, Swap } from './ui';

export type LocalTab = 'groups' | 'rules' | 'invalid';
const TABS: LocalTab[] = ['groups', 'rules', 'invalid'];

const FIELD: Record<string, string> = {
  type: '类型', members: '成员', filter: '包含', exclude_filter: '排除', include_group: '来源策略组', icon: '图标', tolerance: '切换容差',
  'probe.url': '测速地址', 'probe.interval': '测速间隔', 'probe.timeout': '测速超时', 'probe.expected_status': '预期状态码',
  'damping.relative_improvement': '相对改善', 'damping.confirm_rounds': '确认轮数', 'damping.min_dwell': '最短保持',
  'smart.scope': '选择方式', 'smart.exploration_rate': '探索率', 'smart.adaptive_dial': '自适应拨号',
};
const STATE: Record<RuleChange['state'], [string, string]> = {
  edited: ['已修改', 'var(--accent)'], moved: ['已排序', 'var(--accent)'], added: ['本地添加', 'var(--ic-green)'],
  disabled: ['已停用', 'var(--ic-gray)'], deleted: ['已删除', 'var(--bad)'],
};

function fieldText(key: string, value: unknown, label: Client['label']): string {
  if (value == null || value === '') return '默认';
  if (key === 'type') return groupTypeLabel(String(value));
  if (key === 'include_group') return label(String(value));
  if (key === 'smart.scope') return value === 'site' ? '按网站' : '按组';
  if (/relative_improvement|exploration_rate/.test(key)) return `${Number((Number(value) * 100).toFixed(2))}%`;
  if (typeof value === 'boolean') return value ? '开启' : '关闭';
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

function memberText(f: FieldChange, label: Client['label']) {
  const say = (verb: string, names: string[] = []) => (names.length ? `${verb} ${names.map(label).join('、')}` : '');
  return [say('添加', f.added), say('移除', f.removed)].filter(Boolean).join('，') || '调整了顺序';
}

const ruleText = (r: SourceObject) => {
  const field = simpleMatch(r);
  // Two combined rules differ only in what they combine.
  return field ? String(r[field]) : JSON.stringify(Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'action' && k !== 'outbound')));
};

function Change({ from, to }: { from: ReactNode; to: ReactNode }) {
  const full = (v: ReactNode) => (typeof v === 'string' ? tip(v, true) : undefined);
  return <span className="lc-change"><span className="muted" {...full(from)}>{from}</span><Icon name="arrowRight" size={14} /><span {...full(to)}>{to}</span></span>;
}

/** The button that opens the window, on every page that has something to change. */
export function LocalChangesTool({ c, tab, onOpen }: { c: Client; tab: 'groups' | 'rules'; onOpen: () => void }) {
  const changes = localChanges(c.source);
  if (!changes.owner) return null;
  const n = tab === 'groups' ? changes.groups.length : changes.rules.length + Number(!!changes.final);
  return <BarTool icon="local" label={`本地修改，${n} 处`} hint={`本地修改 ${n} 处`} text={<>本地修改<b className="num">{n}</b></>} onClick={onOpen} />;
}

/** Everything changed on this computer, each beside what the subscription says, each with its own way back.
 *  With `subscriptionId`, only what no longer applies to that subscription. */
export function LocalChanges({ c, initial, subscriptionId, close, onEditGroup, onEditRule }: {
  c: Client;
  initial: LocalTab;
  subscriptionId?: string;
  close: () => void;
  onEditGroup?: (g: Group) => void;
  onEditRule?: (rule: SourceObject, patch: number) => void;
}) {
  const [tab, setTab] = useState(initial);
  const [asking, setAsking] = useState(false);
  const { owner, groups, rules, final } = localChanges(c.source);
  const subject = subscriptionId ? c.source?.subscriptions?.find((s) => s.id === subscriptionId) : owner;
  const invalid = subject?.overlay?.invalid ?? [];
  const stale = invalid.filter((entry) => !entry.startsWith('group:')).length;
  const count = { groups: groups.length, rules: rules.length + Number(!!final), invalid: invalid.length };
  const busy = c.doc.saving || c.busy.has('save') || (!!subject && c.busy.has('subscription:' + subject.id));
  const pill = (target: string) => <PolicyPill label={c.label(target)} color={policyColor(target, c.status, c.label)} />;

  // Worked out on the document being saved, so a selection made a moment ago stays. All groups are checked
  // together: those that refer to each other never pass through a half-restored state.
  const restore = (commits: Commit[], name?: string, field?: string) => c.edit((d) => {
    for (const g of localChanges(d).groups) {
      if (name === undefined || g.name === name) putEntity(d, 'groups', g.name, field ? restoreField(g.current, g.original, field) : restoreGroup(g));
    }
    validateGraph(d, (c.status?.nodes ?? []).map((n) => n.name));
  }, c.reportOperationError, commits);
  const subscription = (commits: Commit[], patch: Record<string, unknown>) => c.selectSubscription(subject!.id, { ...patch, edit_only: true }, c.reportOperationError, commits);

  const restoreAll = () => {
    setAsking(false);
    if (tab === 'groups') void c.undoable('策略组已恢复订阅原样', (commits) => restore(commits));
    else if (tab === 'rules') void c.undoable('规则已恢复订阅原样', (commits) => subscription(commits, { restore_rules: true }));
    else void c.undoable('已清理失效的修改', async (commits) => {
      // The core renumbers the rest after each removal: take the last one first.
      for (const entry of [...invalid].reverse()) if (!(await subscription(commits, { remove_invalid: entry }))) return false;
      return true;
    });
  };

  const editable = (rule: RuleChange) => onEditRule && rule.state !== 'deleted' && rule.state !== 'disabled';
  return (
    <>
      <Modal
        wide
        noFieldset
        readOnly
        className="local-changes"
        title={subscriptionId ? '失效的修改' : '本地修改'}
        close={close}
        closeLabel="完成"
        footerLeft={
          <button type="button" className="btn" disabled={busy || !count[tab]} onClick={() => setAsking(true)}>
            {tab === 'invalid' ? '全部清理' : '全部恢复'}
          </button>
        }
      >
        {!subscriptionId && <div className="lc-head">
          <Segmented
            ariaLabel="本地修改分类"
            value={tab}
            onChange={setTab}
            options={[
              { value: 'groups', label: `策略组 ${count.groups}` },
              { value: 'rules', label: `规则 ${count.rules}` },
              { value: 'invalid', label: `已失效 ${count.invalid}` },
            ]}
          />
          <span className="muted">只保存在本机，更新订阅后自动应用</span>
        </div>}
        <Swap id={tab} order={TABS.indexOf(tab)}>
          <div className="lc-list">
            {tab === 'groups' && groups.map((g) => (
              <section key={g.name} className="lc-group" data-changed={g.name}>
                <header>
                  <GroupIcon value={g.current.icon} type={g.current.type} group={g.name} running={c.status?.runtime.state === 'running'} />
                  <b>{c.label(g.name)}</b>
                  <span className="muted">{groupTypeLabel(g.current.type)}</span>
                  {onEditGroup && <IconButton icon="edit" label={`编辑 ${c.label(g.name)}`} hint="编辑" disabled={busy} onClick={() => onEditGroup(g.current)} />}
                  <button type="button" className="btn sm" disabled={busy}
                    onClick={() => void c.undoable(`${c.label(g.name)} 已恢复订阅原样`, (commits) => restore(commits, g.name))}>
                    恢复订阅原样
                  </button>
                </header>
                {g.fields.map((f) => (
                  <div key={f.key} className="lc-field">
                    <span className="muted">{FIELD[f.key] ?? f.key}</span>
                    {f.key === 'members'
                      ? <span className="ell" {...tip(memberText(f, c.label), true)}>{memberText(f, c.label)}</span>
                      : <Change from={fieldText(f.key, f.before, c.label)} to={fieldText(f.key, f.after, c.label)} />}
                    <IconButton icon="undo" label={`恢复${FIELD[f.key] ?? f.key}`} hint="恢复此项" disabled={busy}
                      onClick={() => void c.undoable(`${c.label(g.name)} 的${FIELD[f.key] ?? f.key}已恢复`, (commits) => restore(commits, g.name, f.key))} />
                  </div>
                ))}
              </section>
            ))}
            {tab === 'rules' && final && (
              <div className="lc-rule">
                <KTag label={STATE.edited[0]} color={STATE.edited[1]} />
                <div className="lc-text"><span><RuleTag type="FINAL" />其他流量</span><Change from={pill(final.before)} to={pill(final.after)} /></div>
                <IconButton icon="undo" label="恢复 Final" hint="恢复订阅原样" disabled={busy}
                  onClick={() => void c.undoable('Final 已恢复订阅原样', (commits) => c.edit((d) => { d.kernel.routing!.final = final.before; }, c.reportOperationError, commits))} />
              </div>
            )}
            {tab === 'rules' && rules.map((r) => {
              const [name, color] = STATE[r.state];
              const [was, is] = [r.original && targetOf(r.original), targetOf(r.rule)];
              return (
                <div key={r.index} className="lc-rule" data-rule-change={r.index}>
                  <KTag label={name} color={color} />
                  <div className="lc-text">
                    <span><RuleTag type={ruleType(r.rule)} />
                      {r.original && ruleText(r.original) !== ruleText(r.rule)
                        ? <Change from={ruleText(r.original)} to={ruleText(r.rule)} />
                        : <span className="ell" {...tip(ruleText(r.rule), true)}>{ruleText(r.rule)}</span>}
                    </span>
                    <span><span className="muted num">第 {r.index + 1} 处</span>{was && was !== is ? <Change from={pill(was)} to={pill(is)} /> : pill(is)}</span>
                  </div>
                  {editable(r) && <IconButton icon="edit" label="编辑规则" disabled={busy} onClick={() => onEditRule!(r.rule, r.index)} />}
                  <IconButton icon={r.original ? 'undo' : 'trash'} danger={!r.original} label={r.original ? '恢复订阅原样' : '删除规则'} disabled={busy}
                    onClick={() => void c.undoable(r.original ? '规则已恢复订阅原样' : '规则已删除', (commits) => subscription(commits, { restore_rule: r.index }))} />
                  {r.state === 'deleted' ? <span className="lc-gap" /> : (
                    <SettingSwitch on={r.state !== 'disabled'} ariaLabel={`启用规则 ${ruleText(r.rule)}`} locked={busy} onToggle={() => subscription([], { toggle_rule: r.index })} />
                  )}
                </div>
              );
            })}
            {tab === 'invalid' && invalid.map((entry) => {
              const n = /^rule:(\d+)$/.exec(entry)?.[1];
              const patch = n && subject?.overlay?.rules?.[Number(n)];
              const rule = patch ? object(patch.value ?? patch.original) : null;
              const text = entry === 'final' ? 'Final' : entry.startsWith('group:') ? `策略组 ${c.label(entry.slice(6))}` : rule ? `第 ${Number(n) + 1} 处规则 ${ruleText(rule)}` : entry;
              return (
                <div key={entry} className="lc-rule">
                  <KTag label="已失效" color="var(--ic-gray)" />
                  <div className="lc-text">
                    <span>{rule && <RuleTag type={ruleType(rule)} />}<span className="ell" {...tip(text, true)}>{text}</span></span>
                    <span className="muted">订阅中已没有对应内容，或引用的节点、策略组已不存在</span>
                  </div>
                  <IconButton icon="trash" label="清理" danger disabled={busy}
                    onClick={() => void c.undoable('已清理', (commits) => subscription(commits, { remove_invalid: entry }))} />
                </div>
              );
            })}
            {!count[tab] && <Empty>{tab === 'invalid' ? '没有失效的修改' : '没有本地修改'}</Empty>}
          </div>
        </Swap>
      </Modal>
      {asking && (
        <ConfirmModal
          title={tab === 'invalid' ? '清理全部失效的修改？' : tab === 'rules' ? '恢复全部规则？' : '恢复全部策略组？'}
          confirmLabel={tab === 'invalid' ? '清理' : '恢复'}
          danger
          close={() => setAsking(false)}
          onConfirm={restoreAll}
        >
          <p>{tab === 'invalid' ? '这些修改已不再生效。' : tab === 'rules' ? `本地添加的规则也会删除。${stale ? `已失效的 ${stale} 处规则修改会一并清除。` : ''}` : '仍然有效的节点选择、固定和权重会保留。'}</p>
        </ConfirmModal>
      )}
    </>
  );
}
