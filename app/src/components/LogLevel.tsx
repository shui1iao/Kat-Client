import { KTag } from './labels';
import { filterClass } from './PageBar';
import { Select } from './ui';

const levels = ['all', 'info', 'warn', 'error', 'debug'].map((value) => ({
  value,
  label: value === 'all' ? '全部等级' : value,
}));

export function LogLevelFilter({ ariaLabel, value, onChange }: {
  ariaLabel: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <Select ariaLabel={ariaLabel} className={filterClass(value !== 'all')} value={value} onChange={onChange} options={levels} />
  );
}

export function LogLevelTag({ level }: { level: string }) {
  return (
    <span>
      <KTag
        label={level}
        className={'log-level is-' + level}
        color={level === 'error' ? 'var(--bad)' : level === 'warn' ? 'var(--warn)' : 'var(--text-3)'}
      />
    </span>
  );
}
