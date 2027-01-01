import { useState, type HTMLAttributes, type KeyboardEvent, type ReactNode } from 'react';
import { clockStr } from '../client/display';
import { flowRuleDraft, type FlowRuleSource } from '../client/flowRule';
import type { ClosedConnection, ConnectionInfo, ConnLogEntry } from '../client/types';
import type { Client } from '../client/useClient';
import { RuleEditor } from '../pages/Rules';
import { DomainIcon } from './EntityIcons';
import { FlowExitCell, FlowTargetCell, useNodeProtoMap } from './FlowCells';
import { FlowDetail } from './FlowDetail';
import { PolicyReveal } from './PolicyReveal';
import { tip } from './Tooltip';

// Keep the editor above the virtual rows so scrolling the source row away cannot close it.
export function useFlowEntries(c: Client) {
  const nodeProtoMap = useNodeProtoMap(c);
  const [ruleFlow, setRuleFlow] = useState<FlowRuleSource | null>(null);
  return {
    entryProps: {
      labelOf: c.label,
      nodeProtoMap,
      canCreateRule: c.connected && !c.doc.saving,
      onCreateRule: (flow: FlowRuleSource) => setRuleFlow(Array.isArray(flow.chain) ? flow : { ...flow, chain: [] }),
    },
    editor: ruleFlow && <RuleEditor c={c} draft={flowRuleDraft(ruleFlow, c.source)} close={() => setRuleFlow(null)} />,
  };
}

export function flowToggleProps(open: boolean, toggle: () => void) {
  return {
    role: 'row',
    tabIndex: 0,
    'aria-expanded': open,
    onClick: toggle,
    onKeyDown: (e: KeyboardEvent<HTMLDivElement>) => {
      if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        toggle();
      }
    },
  };
}

type FlowEntryProps = ReturnType<typeof useFlowEntries>['entryProps'] & {
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
} & (
  | { kind: 'log'; entry: ConnLogEntry }
  | {
      kind: 'active' | 'closed';
      entry: ConnectionInfo | ClosedConnection;
      nested: boolean;
      context: Pick<HTMLAttributes<HTMLDivElement>, 'onPointerDown' | 'onKeyDownCapture' | 'onContextMenu' | 'onBlur'>;
      extraActions?: () => ReactNode;
    }
);

export function FlowEntry(props: FlowEntryProps) {
  const { entry, open, onToggle, labelOf, nodeProtoMap, canCreateRule, onCreateRule } = props;
  const log = props.kind === 'log';
  const nested = !log && props.nested;
  const name = entry.dest_host || entry.host || entry.target;
  const rawChain = Array.isArray(entry.chain) ? entry.chain : [];
  return (
    <div className={(log ? 'conn-log-entry' : 'conn-entry') + (open ? ' is-open' : '')}>
      <div
        className={'row flow-row' + (log ? ' has-time' : nested ? ' is-nested' : '') + (open ? ' on' : '')}
        {...flowToggleProps(open, onToggle)}
        data-conn-id={log ? undefined : props.entry.id}
        aria-label={log ? '连接日志 ' + name : undefined}
        {...(!log && props.context)}
      >
        {log && (
          <time className="num muted" {...tip(props.entry.time)}>
            {clockStr(props.entry.time)}
          </time>
        )}
        <span className="flow-lead">
          <DomainIcon domain={log ? name || '' : name} ip={entry.dest_ip} rule={entry.rule} />
        </span>
        <FlowTargetCell
          name={log ? name || '—' : name}
          rule={entry.rule}
          title={!log && name && name !== entry.target ? `${name} · ${entry.target}` : entry.target}
          network={entry.network}
          processName={nested ? undefined : entry.process_name ?? null}
          processPath={entry.process_path}
        />
        <FlowExitCell chain={rawChain.map(labelOf)} />
        {props.children}
      </div>
      <PolicyReveal open={open}>
        {() => (
          <FlowDetail
            e={props.kind === 'active' ? { ...props.entry, end: undefined } : entry}
            rawChain={rawChain}
            labelOf={labelOf}
            nodeProtoMap={nodeProtoMap}
            canCreateRule={canCreateRule}
            onCreateRule={() => onCreateRule(entry)}
            extraActions={log ? undefined : props.extraActions?.()}
          />
        )}
      </PolicyReveal>
    </div>
  );
}
