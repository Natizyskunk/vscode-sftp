import { COMMAND_UPLOAD } from '../constants';
import { upload } from '../fileHandlers';
import { checkFileCommand } from './abstract/createCommand';
import { uriFromfspath, withoutIgnore } from './shared';

export default checkFileCommand({
  id: COMMAND_UPLOAD,
  getFileTarget: uriFromfspath,

  handleFile: withoutIgnore(upload),
});
