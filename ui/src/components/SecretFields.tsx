import { useId } from 'react';
import type { SecretSetting } from '../settings';

interface Props {
  secret: SecretSetting;
  onChange: (secret: SecretSetting) => void;
  /** Whether secrets can come from the inspector's environment variables; a shared inspector says no. */
  envSecrets: boolean;
  sourceLabel: string;
  valueLabel: string;
  /** Shown while no value is stored. */
  placeholder?: string;
}

/** Where a secret comes from and its value, which never comes back from the backend. */
export function SecretFields({ secret, onChange, envSecrets, sourceLabel, valueLabel, placeholder = '' }: Props) {
  const id = useId();
  return (
    <>
      <label htmlFor={`${id}-source`}>{sourceLabel}</label>
      <select id={`${id}-source`} value={secret.source} onChange={(e) => onChange({ source: e.target.value as 'value' | 'env', value: '' })}>
        <option value="value">Value, kept in the inspector's memory</option>
        {(envSecrets || secret.source === 'env') && <option value="env">Environment variable of the inspector</option>}
      </select>
      <label htmlFor={`${id}-secret`}>{secret.source === 'env' ? 'Variable' : valueLabel}</label>
      <input
        id={`${id}-secret`}
        type={secret.source === 'env' ? 'text' : 'password'}
        autoComplete="off"
        spellCheck={false}
        placeholder={
          secret.lost ? 'Enter it again' : secret.masked && secret.source === 'value' ? `Stored: ${secret.masked}` : secret.source === 'env' ? 'AGENT_TOKEN' : placeholder
        }
        value={secret.value}
        onChange={(e) => onChange({ ...secret, value: e.target.value })}
      />
    </>
  );
}
