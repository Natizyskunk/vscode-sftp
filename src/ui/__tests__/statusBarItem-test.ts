jest.mock('vscode', () => ({
  window: { createStatusBarItem: () => ({ text: '', tooltip: '', show() {} }) },
  StatusBarAlignment: { Left: 1 },
}));

import StatusBarItem from '../statusBarItem';

describe('status bar spinner (ISSUES #42)', () => {
  test('keeps spinning until the last transfer stops', () => {
    const item = new StatusBarItem('SFTP', 'tooltip', 'command');
    item.startSpinner();
    item.startSpinner();

    item.stopSpinner(); // the small file is done, the big one still runs
    expect(item.isSpinning()).toBe(true);

    item.stopSpinner();
    expect(item.isSpinning()).toBe(false);
  });

  test('an extra stop does not break the next start', () => {
    const item = new StatusBarItem('SFTP', 'tooltip', 'command');
    item.stopSpinner();
    item.startSpinner();
    expect(item.isSpinning()).toBe(true);
    item.stopSpinner();
  });
});
