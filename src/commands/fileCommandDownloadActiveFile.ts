import { COMMAND_DOWNLOAD_ACTIVEFILE } from '../constants';
import { downloadFile } from '../fileHandlers';
import { checkFileCommand } from './abstract/createCommand';
import { getActiveDocumentUri, withoutIgnore } from './shared';

export default checkFileCommand({
  id: COMMAND_DOWNLOAD_ACTIVEFILE,
  getFileTarget: getActiveDocumentUri,

  handleFile: withoutIgnore(downloadFile),
});
