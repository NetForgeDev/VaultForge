mod dashboard;
mod popup;
mod updater;

use crate::ui::MainWindow;
use crate::ui_helpers::UiContext;

pub(crate) fn wire_callbacks(window: &MainWindow, ctx: &UiContext) {
    popup::wire_popup_callbacks(window, ctx);
    dashboard::wire_dashboard_callbacks(window, ctx);
    updater::wire_update_callbacks(window, ctx);
}
