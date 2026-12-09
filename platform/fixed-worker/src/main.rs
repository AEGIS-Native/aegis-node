#[cfg(any(target_os="linux",target_os="android",target_os="macos"))]
fn main(){
    let args:Vec<_>=std::env::args().collect();
    let rc=(||{
        if args.len()!=5{return None;}
        Some(aegis_node_fixed_worker::child(args[1].parse().ok()?,args[2].parse().ok()?,
            args[3].parse().ok()?,args[4].parse().ok()?))
    })().unwrap_or(20);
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
