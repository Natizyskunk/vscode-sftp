import * as output from '../ui/output';
import logger from '../logger';
import { showErrorMessage } from '../host';

export function reportError(err: unknown, ctx?: string) {
  let errorString: string;
  if (err instanceof Error) {
    errorString = err.message;
    logger.error(`${err.stack}`, ctx);
  } else if (err === '') {
    // `throw ''` is used to abort silently, e.g. when VS Code passes the unresolved
    // "${command:sftp.sync.remoteToLocal}" variable instead of a file.
    return;
  } else {
    errorString =
      typeof err === 'string'
        ? err
        : err && typeof (err as any).message === 'string'
          ? (err as any).message
          : String(err);
    logger.error(errorString, ctx);
  }

  showErrorMessage(errorString, 'Detail').then(result => {
    if (result === 'Detail') {
      output.show();
    }
  });
  return;
}
