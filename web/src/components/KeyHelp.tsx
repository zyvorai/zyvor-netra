import { useState } from 'react';

// Generic read commands for the sign-in page: default names only, never a value.
export const KEY_COMMANDS = [
  {
    where: 'Kubernetes (Helm or netractl install)',
    command: "kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo",
  },
  { where: 'scripts/deploy-remote.sh, on the controller host', command: 'cat ~/.netra/api-key' },
];

function Command({ where, command }: { where: string; command: string }) {
  const [label, setLabel] = useState('Copy');
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setLabel('Copied');
    } catch {
      setLabel('Select and copy');
    }
  }
  return (
    <div className="login-cmd">
      <span>{where}</span>
      <div>
        <code>{command}</code>
        <button type="button" className="login-copy" onClick={copy} aria-label={`${label}: ${where}`}>
          {label}
        </button>
      </div>
    </div>
  );
}

export default function KeyHelp() {
  return (
    <details className="login-help">
      <summary>Don’t have the key?</summary>
      <p>A default install generates a random key. Run the command for your install, then paste the whole output.</p>
      {KEY_COMMANDS.map((c) => (
        <Command key={c.where} {...c} />
      ))}
      <p>These are the default namespace and Secret names; use yours if the install differs.</p>
    </details>
  );
}
