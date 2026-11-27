import * as vscode from 'vscode';
import { GitExtension, API, Status, Change, Repository } from './git';

export { API as GitAPI, Repository, Status, Change };

export async function getGitService(): Promise<API> {
  const extension = vscode.extensions.getExtension<GitExtension>('vscode.git');
  if (!extension) {
    throw new Error("VS Code's built-in Git extension is disabled; Upload Changed Files needs it.");
  }
  const gitExtension = extension.isActive ? extension.exports : await extension.activate();
  return gitExtension.getAPI(1);
}
