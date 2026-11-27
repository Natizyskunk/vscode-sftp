jest.mock('vscode', () => ({
  MarkdownString: class {
    value: string;
    isTrusted = false;
    constructor(value = '', public supportThemeIcons = false) {
      this.value = value;
    }
    appendMarkdown(text: string) {
      this.value += text;
      return this;
    }
  },
}));

import { buildStatusBarMenu } from '../statusBarMenu';

// Markdown links [text](command:id?args); the text may contain backslash-escaped characters.
function links(markdown: string) {
  const re = /\[((?:\\.|[^\]\\])*)\]\(command:([^)?]*)(?:\?([^)]*))?\)/g;
  const result: Array<{ label: string; command: string; args: unknown }> = [];
  let match: RegExpExecArray | null;
  while ((match = re.exec(markdown))) {
    const [, label, command, args] = match;
    result.push({
      label: label.replace(/\\(.)/g, '$1'),
      command,
      args: args ? JSON.parse(decodeURIComponent(args)) : undefined,
    });
  }
  return result;
}

describe('status bar hover menu', () => {
  test('lists the four actions, then every profile with the active one checked', () => {
    const md = buildStatusBarMenu(['local', 'dev', 'prod'], 'dev');
    expect(md.isTrusted).toBe(true);
    expect(links(md.value)).toEqual([
      { label: '$(gear) Config', command: 'sftp.config', args: undefined },
      { label: '$(output) View log', command: 'sftp.toggleOutput', args: undefined },
      { label: '$(cloud-upload) Upload Changed Files', command: 'sftp.upload.changedFiles', args: undefined },
      { label: '$(debug-stop) Cancel All Transfers', command: 'sftp.cancelAllTransfer', args: undefined },
      { label: '$(blank) local', command: 'sftp.setProfile', args: ['local'] },
      { label: '$(check) dev', command: 'sftp.setProfile', args: ['dev'] },
      { label: '$(blank) prod', command: 'sftp.setProfile', args: ['prod'] },
    ]);
    expect(md.value.indexOf('**Actions**')).toBeLessThan(md.value.indexOf('**Profiles**'));
  });

  test('profile names with special characters survive the link', () => {
    const md = buildStatusBarMenu(['a (b) & "c"', 'x[1]'], null);
    const profileLinks = links(md.value).filter(l => l.command === 'sftp.setProfile');
    expect(profileLinks.map(l => l.args)).toEqual([['a (b) & "c"'], ['x[1]']]);
    expect(profileLinks.map(l => l.label)).toEqual(['$(blank) a (b) & "c"', '$(blank) x[1]']);
  });

  test('without profiles there is no Profiles section', () => {
    const md = buildStatusBarMenu([], null);
    expect(md.value).not.toContain('Profiles');
    expect(links(md.value)).toHaveLength(4);
  });
});
