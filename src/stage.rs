//! The name of the last step a turn entered, for the person who has to find
//! out why it ended "uncertain". A fixed word only: no mission text, no
//! credential, no path. It decides nothing.
use std::sync::Mutex;
static LAST:Mutex<String>=Mutex::new(String::new());
pub fn at(step:&str){if let Ok(mut l)=LAST.lock(){l.clear();l.push_str(step);}}
pub fn last()->String{LAST.lock().map(|l|l.clone()).unwrap_or_default()}
