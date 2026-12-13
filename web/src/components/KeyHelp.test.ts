import { describe, expect, it } from 'vitest';
import { KEY_COMMANDS } from './KeyHelp';

describe('sign-in key commands', () => {
  it('names the default Secret and key, the K3s form, and the deploy-remote file', () => {
    expect(KEY_COMMANDS.map((c) => c.command)).toEqual([
      "kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo",
      "sudo k3s kubectl -n netra-system get secret netra-auth -o jsonpath='{.data.api-key}' | base64 -d; echo",
      'cat ~/.netra/api-key',
    ]);
  });

  it('says the key file exists only for deploy-remote installs', () => {
    const file = KEY_COMMANDS.find((c) => c.command.startsWith('cat '));
    expect(file?.where).toMatch(/only if/i);
  });
});
