jest.mock('vscode', () => ({
  window: {
    createStatusBarItem: () => ({ text: '', tooltip: '', show() {} }),
    createOutputChannel: () => ({ appendLine() {}, show() {}, hide() {} }),
    showErrorMessage: () => Promise.resolve(),
  },
  StatusBarAlignment: { Left: 1 },
  workspace: { getConfiguration: () => ({ get: () => undefined }) },
}));
jest.mock('../../host', () => ({ ...jest.requireActual('../../host'), executeCommand: jest.fn() }));

import app from '../../app';
import { executeCommand } from '../../host';
import StatusBarItem from '../../ui/statusBarItem';
import statusBarClick from '../commandStatusBarClick';
import { createCommand } from '../abstract/createCommand';

test('clicking the status bar item clears the status and opens the profile picker', async () => {
  app.sftpBarItem.updateStatus(StatusBarItem.Status.error);
  expect(app.sftpBarItem.getText()).toContain('$(issue-opened)');

  const Click = createCommand({ ...statusBarClick, name: 'click' });
  await new Click().run();

  expect(app.sftpBarItem.getText()).not.toContain('$(issue-opened)');
  expect(executeCommand).toHaveBeenCalledWith('sftp.setProfile');
});
