#[cfg(any(target_os="linux",target_os="android",target_os="macos"))]
fn main(){
    let args:Vec<_>=std::env::args().collect();
    #[cfg(all(target_os="linux",target_arch="x86_64"))]
    if args.get(1).map(String::as_str)==Some("owner"){
        std::process::exit(aegis_node_fixed_worker::owner_cli(&args[2..]));
    }
    let rc=(||{
        #[cfg(all(target_os="linux",target_arch="x86_64"))]
        if args.len()==7 && args[5]==aegis_node_fixed_worker::INVENTORY {
            return Some(aegis_node_fixed_worker::inventory_child(args[1].parse().ok()?,args[2].parse().ok()?,
                args[3].parse().ok()?,args[4].parse().ok()?,&args[6]));
        }
        #[cfg(any(target_os="linux",target_os="android"))]
        if args.len()==6&&args[5]=="duty-v1"{
            return Some(aegis_node_fixed_worker::child_controlled(args[1].parse().ok()?,args[2].parse().ok()?,args[3].parse().ok()?,args[4].parse().ok()?));
        }
        #[cfg(any(target_os="android",all(target_os="linux",target_arch="x86_64")))]
        if args.len()==7&&args[5]==aegis_node_fixed_worker::slot_check::MODE{
            return Some(aegis_node_fixed_worker::slot_check::child(args[1].parse().ok()?,args[2].parse().ok()?,args[3].parse().ok()?,args[4].parse().ok()?,&args[6]));
        }
        #[cfg(any(target_os="android",all(target_os="linux",target_arch="x86_64")))]
        if args.len()==7&&args[5]==aegis_node_fixed_worker::compare::MODE{
            return Some(aegis_node_fixed_worker::compare::child(args[1].parse().ok()?,args[2].parse().ok()?,args[3].parse().ok()?,args[4].parse().ok()?,&args[6]));
        }
        if args.len()!=5{return None;}
        Some(aegis_node_fixed_worker::child(args[1].parse().ok()?,args[2].parse().ok()?,
            args[3].parse().ok()?,args[4].parse().ok()?))
    })().unwrap_or(20);
    #[cfg(any(target_os="linux",target_os="android"))]
    let rc=aegis_node_fixed_worker::ended(rc,args.get(3).and_then(|m|m.parse().ok()).unwrap_or(0));
    std::process::exit(rc);
}
#[cfg(windows)]
mod workload;
#[cfg(windows)]
mod windows_child;
#[cfg(windows)]
fn main(){
    let args:Vec<_>=std::env::args().collect();
    let rc=(||{
        if args.len()!=4||args[1]!="--aegis-fixed-v1"{return None;}
        Some(windows_child::child(args[2].parse().ok()?,args[3].parse().ok()?))
    })().unwrap_or(20);
    std::process::exit(rc);
}
#[cfg(not(any(target_os="linux",target_os="android",target_os="macos",windows)))]
fn main(){std::process::exit(20);}
