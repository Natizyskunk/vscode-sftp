import { COMMAND_SET_PROFILE, COMMAND_STATUS_BAR_CLICK } from '../constants';
import app from '../app';
import { executeCommand } from '../host';
import StatusBarItem from '../ui/statusBarItem';
import { checkCommand } from './abstract/createCommand';

// Clicking the status bar item clears a warning/error icon and opens the profile
// picker. The log and other actions are in the item's hover menu.
export default checkCommand({
  id: COMMAND_STATUS_BAR_CLICK,

  handleCommand() {
    app.sftpBarItem.updateStatus(StatusBarItem.Status.ok);
    return executeCommand(COMMAND_SET_PROFILE);
  },
});
