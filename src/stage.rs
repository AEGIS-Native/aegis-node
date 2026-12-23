//! The name of the last step a turn entered, for the person who has to find
//! out why it ended "uncertain". A fixed word only: no mission text, no
//! credential, no path. It never allows anything. The Windows host reads it to
//! choose what the person is told and when to look again (`windows_run.rs`).
use std::sync::Mutex;
/// Put before the last step when a job ended before its claim was sent and with nothing held.
pub const NOT_BEGUN:&str="turn.not_begun";
static LAST:Mutex<String>=Mutex::new(String::new());
pub fn at(step:&str){if let Ok(mut l)=LAST.lock(){l.clear();l.push_str(step);}}
pub fn last()->String{LAST.lock().map(|l|l.clone()).unwrap_or_default()}
