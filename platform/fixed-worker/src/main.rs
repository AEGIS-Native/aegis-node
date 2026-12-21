#[cfg(any(target_os="linux",target_os="android",target_os="macos"))]
fn main(){
    let args:Vec<_>=std::env::args().collect();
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
        if args.len()!=5{return None;}
        Some(aegis_node_fixed_worker::child(args[1].parse().ok()?,args[2].parse().ok()?,
            args[3].parse().ok()?,args[4].parse().ok()?))
    })().unwrap_or(20);
    std::process::exit(rc);
}
#[cfg(not(any(target_os="linux",target_os="android",target_os="macos")))]
fn main(){std::process::exit(20);}
