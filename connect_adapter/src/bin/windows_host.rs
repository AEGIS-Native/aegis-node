//! The host of the Windows app: `connect` once, `run` while the owner lets it work. The shell starts it, reads its lines
//! and stops it by closing stdin. No secrets in the arguments: slot tag and package SHA256 are names, not keys.
//! No service, no scheduled task, no window for a person.
#[cfg(windows)]
mod windows{
    use aegis_node_connect_adapter::windows_host::{WindowsHost,WindowsInstallation,PairCancellation,HostError,InitialCpuAllocation,InstallStage};
    use aegis_node_connect_adapter::windows_connect::{result_code,After};
    use aegis_node_connect_adapter::windows_run::{self as run_contract,Host as RunCalls,Permission,RecordState,StreamEnd,UnitEvent};
    use std::{ffi::c_void,path::PathBuf,ptr,sync::mpsc,time::Duration};
    type H=*mut c_void;
    #[repr(C)] struct Point{x:i32,y:i32}
    #[repr(C)] struct Msg{window:H,message:u32,wparam:usize,lparam:isize,time:u32,point:Point,private:u32}
    #[link(name="user32")]
    extern "system"{
        fn CreateWindowExW(ex:u32,class:*const u16,name:*const u16,style:u32,
            x:i32,y:i32,w:i32,h:i32,parent:H,menu:H,instance:H,param:H)->H;
        fn DestroyWindow(window:H)->i32;
        fn PeekMessageW(msg:*mut Msg,window:H,min:u32,max:u32,remove:u32)->i32;
        fn TranslateMessage(msg:*const Msg)->i32;
        fn DispatchMessageW(msg:*const Msg)->isize;
    }
    #[link(name="kernel32")]
    extern "system"{fn GetModuleHandleW(name:*const u16)->H;}
    fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
    // The Hub's time once an answer was followed, this computer's own until then.
    use aegis_node_core::hub_clock::now_ms as now;
    fn hex32(s:&str)->Option<[u8;32]>{
        if s.len()!=64||!s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return None;}
        let mut out=[0;32];for (i,b) in out.iter_mut().enumerate(){*b=u8::from_str_radix(&s[2*i..2*i+2],16).ok()?;}
        (out!=[0;32]).then_some(out)
    }
    fn config(args:&[std::ffi::OsString])->Option<WindowsInstallation>{
        if args.len()!=9{return None;}
        Some(WindowsInstallation{key_dir:PathBuf::from(&args[0]),receipt_dir:PathBuf::from(&args[1]),
            ledger_dir:PathBuf::from(&args[2]),worker_dir:PathBuf::from(&args[3]),
            slot_tag:hex32(args[4].to_str()?)?,worker_release_sha256:hex32(args[5].to_str()?)?,
            owner:args[6].to_str()?.into(),agent:args[7].to_str()?.into(),label:args[8].to_str()?.into()})
    }
    // One Connect attempt for the desktop shell (3209): no dialog, no typed
    // id. Lines on stdout: `STATE waiting_browser`, `STATE finishing`, then
    // exactly one `RESULT <code> ...`. Closing stdin (or the byte Q) cancels;
    // once the token exchange has begun the attempt always runs to its
    // durable result. The hidden top-level window is this process's own, as
    // pair_native requires; the shell brings itself to the front.
    fn connect(mut host:WindowsHost,allocation:InitialCpuAllocation)->i32{
        let after=|host:&WindowsHost|match host.install_stage(){
            InstallStage::Fresh|InstallStage::DeviceOnly=>After::NothingExchanged,
            InstallStage::ReceiptPresent=>After::PairedWithoutLedger,
            InstallStage::LedgerPresent=>After::Paired,
            InstallStage::ReconciliationRequired=>After::Unclear,
        };
        let stage=host.install_stage();
        if !matches!(stage,InstallStage::Fresh|InstallStage::DeviceOnly){
            println!("RESULT {}",result_code(false,false,after(&host)));return 1;
        }
        // Nothing was sent yet: the person sets the clock and presses Connect again.
        if WindowsHost::clock_surely_wrong(){println!("RESULT clock_wrong");return 1;}
        let class=wide("STATIC");let title=wide("AEGIS Node");
        let hwnd=unsafe{CreateWindowExW(0,class.as_ptr(),title.as_ptr(),
            0x80000000,0,0,0,0,ptr::null_mut(),ptr::null_mut(),
            GetModuleHandleW(ptr::null()),ptr::null_mut())};
        if hwnd.is_null(){println!("RESULT not_connected");return 1;}
        let cancel=PairCancellation::new();
        let stdin_cancel=cancel.clone();
        std::thread::spawn(move||{
            use std::io::Read;
            let mut byte=[0u8;1];
            loop{match std::io::stdin().read(&mut byte){
                Ok(1) if byte[0]!=b'Q'=>continue,
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                _=>{stdin_cancel.cancel();return;}
            }}
        });
        let (send,recv)=mpsc::sync_channel(1);let own=hwnd as usize;
        let worker_cancel=cancel.clone();
        println!("STATE waiting_browser");
        let task=std::thread::spawn(move||{
            // DeviceOnly = an earlier attempt ended before any exchange (the
            // durable intent is absent), so the same protected key continues.
            let result=if stage==InstallStage::Fresh{host.install_and_pair(own,allocation,now,&worker_cancel)}
                else{host.resume_unpaired_install(own,allocation,now,&worker_cancel)};
            let _=send.send(result);
            host
        });
        let mut finishing=false;
        let result=loop{
            match recv.try_recv(){Ok(result)=>break result,Err(mpsc::TryRecvError::Disconnected)=>break Err(HostError::PairingUnverified),
                Err(mpsc::TryRecvError::Empty)=>{}}
            let mut msg:Msg=unsafe{std::mem::zeroed()};
            while unsafe{PeekMessageW(&mut msg,ptr::null_mut(),0,0,1)}!=0{
                unsafe{TranslateMessage(&msg);DispatchMessageW(&msg);}
            }
            if !finishing&&cancel.finishing(){finishing=true;println!("STATE finishing");}
            std::thread::sleep(Duration::from_millis(15));
        };
        unsafe{DestroyWindow(hwnd);}
        let Ok(host)=task.join()else{println!("RESULT uncertain");return 1;};
        let cancelled=matches!(result,Err(HostError::Cancelled));
        let code=result_code(result.is_ok(),cancelled,after(&host));
        if code=="connected"{
            // Ids and the public handle only; no credential is printed. The
            // handle is last because it may contain spaces.
            let (owner,agent,handle)=host.paired_selection();
            println!("RESULT connected owner={owner} agent={agent} handle={}",handle.unwrap_or(""));
            return 0;
        }
        println!("RESULT {code}");
        if code=="cancelled"{2}else{1}
    }
    /// The `run` host's real calls: the existing WindowsHost composition,
    /// nothing new about how a unit is checked or run.
    struct RunHost{
        host:WindowsHost,
        qualification:PathBuf,
        cpu:u64,
        expiry:u64,
        memory:u64,
        stopped:std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl RunHost{
        fn stopped_now(&self)->bool{self.stopped.load(std::sync::atomic::Ordering::SeqCst)}
    }
    fn removed()->bool{run_contract::says_removed(&aegis_node_core::stage::last())}
    impl RunCalls for RunHost{
        fn consent(&mut self)->run_contract::Consent{
            aegis_node_core::stage::at("consent");
            match self.host.follow_hub(){
                Ok(())=>{},Err(HostError::ClockWrong)=>return run_contract::Consent::ClockWrong,
                Err(_)=>return run_contract::no_consent(&aegis_node_core::stage::last()),
            }
            aegis_node_core::stage::at("consent");
            match self.host.ensure_owner_consent(self.cpu,self.expiry,now){
                Ok(())=>run_contract::Consent::Given,
                Err(HostError::StatusUnverified)=>run_contract::no_consent(&aegis_node_core::stage::last()),
                Err(_)=>run_contract::Consent::Unusable,
            }
        }
        fn record(&mut self)->RecordState{self.host.record_state(&self.qualification,now())}
        fn measure(&mut self,progress:&mut dyn FnMut(u8))->&'static str{
            let stopped=self.stopped.clone();
            WindowsHost::measure_qualification_watched(&self.qualification,progress,
                move||stopped.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn report(&mut self)->run_contract::ReportEnd{
            use run_contract::ReportEnd;
            aegis_node_core::stage::at("report");
            if self.host.report_qualification(&self.qualification,now).is_ok(){return ReportEnd::Taken;}
            let step=aegis_node_core::stage::last();eprintln!("stage {step}");
            if removed(){return ReportEnd::Removed;}
            // 429 and 5xx are the Hub's bad moment, not a no to this report.
            if run_contract::says_no(&step){ReportEnd::Refused}else{ReportEnd::Unreachable}
        }
        fn permission(&mut self)->Permission{
            aegis_node_core::stage::at("permission");
            let p=self.host.permission(&self.qualification,self.cpu,self.expiry,now);
            if p==Permission::HubUnreachable{let step=aegis_node_core::stage::last();eprintln!("stage {step}");return run_contract::unanswered(&step);}
            if matches!(p,Permission::LastJobOpen{..}|Permission::Blocked("recovery_required")){eprintln!("stage {}",aegis_node_core::stage::last());}
            p
        }
        fn stream(&mut self,unit:&mut dyn FnMut(UnitEvent))->StreamEnd{
            // The stored record supplies processors, rate and the stop envelope
            // inside the turn; these are the shell's consent window and memory.
            let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
                owner_cpu_us:self.cpu,memory_bytes:self.memory,
                rate_basis_points:0,processors:0,observe_stop_us:0,burst_accounting_us:0,measured_at_ms:0,
                qualification_expires_at_ms:self.expiry,consent_expires_at_ms:self.expiry};
            let stopped=self.stopped.clone();let opened=std::time::Instant::now();
            let end=match self.host.run_event_stream(&self.qualification,limits,Default::default(),now,
                move||!stopped.load(std::sync::atomic::Ordering::SeqCst),unit){
                Ok(aegis_node_connect_adapter::windows_host::WakeResult::ReconcileRequired)=>run_contract::unsettled(&aegis_node_core::stage::last()),
                Ok(aegis_node_connect_adapter::windows_host::WakeResult::AllowanceUsed{retry_at_ms})=>StreamEnd::AllowanceUsed{retry_at_ms},
                Ok(_)=>StreamEnd::Ended,
                Err(_)=>run_contract::failed(&aegis_node_core::stage::last()),
            };
            // For support only: stdout keeps its fixed lines, nothing reads this one to decide.
            eprintln!("session {end:?} after {} s, {}",opened.elapsed().as_secs(),aegis_node_core::stage::last());
            if matches!(end,StreamEnd::Unsettled|StreamEnd::Failed){eprintln!("stage {}",aegis_node_core::stage::last());}
            end
        }
        fn wait_owner_idle(&mut self)->bool{
            let stopped=self.stopped.clone();
            self.host.wait_owner_idle(move||stopped.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn name(&self)->String{self.host.name()}
        fn sleep(&mut self,ms:u64){
            let end=std::time::Instant::now()+std::time::Duration::from_millis(ms);
            while !self.stopped_now()&&std::time::Instant::now()<end{
                std::thread::sleep(std::time::Duration::from_millis(10)
                    .min(end.saturating_duration_since(std::time::Instant::now())));
            }
        }
        fn stopped(&self)->bool{self.stopped_now()}
    }
    /// True until the shell closes stdin or sends Q.
    fn stopper()->std::sync::Arc<std::sync::atomic::AtomicBool>{
        let stopped=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));let reader=stopped.clone();
        std::thread::spawn(move||{
            use std::io::Read;
            let mut byte=[0u8;1];
            loop{match std::io::stdin().read(&mut byte){
                Ok(1) if byte[0]!=b'Q'=>continue,
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                _=>{reader.store(true,std::sync::atomic::Ordering::SeqCst);return;}
            }}
        });
        stopped
    }
    /// Measures this PC for this version, connected or not: it needs no key and asks nobody.
    fn measure(dir:&std::ffi::OsStr)->i32{
        let stopped=stopper();
        let code=WindowsHost::measure_qualification_watched(std::path::Path::new(dir),&mut |n|println!("STATE measuring {n}"),
            move||stopped.load(std::sync::atomic::Ordering::SeqCst));
        eprintln!("stage measured {code}");println!("RESULT {code}");if code=="measured_pass"{0}else{1}
    }
    /// A version proves itself before it is the one in use: its own files, the key, the records, one answer of the Hub.
    /// Reads only. `later`: the Hub or the clock did not allow an answer now, that is no fault of the version.
    fn prove(i:WindowsInstallation)->i32{
        let answer=(||{
            if !WindowsHost::package_is_whole(){return "bad_files";}
            let Ok(host)=WindowsHost::open_installation(i)else{return "bad_folders";};
            if host.install_stage()!=InstallStage::LedgerPresent{return "bad_records";}
            aegis_node_core::stage::at("prove");
            match host.follow_hub(){Ok(())=>"good",Err(HostError::ClockWrong)=>"later",
                // An answer of the Hub, also a no, was signed for with the key and read with the records.
                Err(_) if aegis_node_core::stage::last().contains("hub ")=>"later",
                Err(_)=>"unclear"}
        })();
        println!("RESULT {answer}");if answer=="good"{0}else{1}
    }
    /// `update HOME GET IN_USE SLOT auto|owner`: asks, checks and loads. `update-set HOME IN_USE on|off|show|failed BUILD`.
    fn update(args:&[std::ffi::OsString])->i32{
        use aegis_node_connect_adapter::windows_update as u;
        let text=|i:usize|args.get(i).and_then(|a|a.to_str()).unwrap_or("");
        let home=PathBuf::from(&args[0]);
        let stopped=stopper();
        // The name this program was built under decides, not an argument and not a file.
        let source=if env!("CARGO_BIN_NAME")=="aegis-node-windows-host-trial"{u::Source::Folder(PathBuf::from(r"C:\Users\Public\aegis-trial-hub"))}else{u::Source::Hub};
        let a=u::ask(&source,&home,&PathBuf::from(&args[1]),text(2),text(3),text(4)=="owner",move||!stopped.load(std::sync::atomic::Ordering::SeqCst));
        if a.in_use_stopped{println!("NOTE in_use_stopped");}
        println!("RESULT {} {} {}",a.word,if a.build.is_empty(){"-"}else{&a.build},if a.version.is_empty(){"-"}else{&a.version});0
    }
    fn update_set(args:&[std::ffi::OsString])->i32{
        use aegis_node_connect_adapter::windows_update as u;
        let text=|i:usize|args.get(i).and_then(|a|a.to_str()).unwrap_or("");
        let home=PathBuf::from(&args[0]);
        let done=match (text(2),args.len()){
            ("on"|"off",3)=>u::set_auto(&home,text(1),text(2)=="on").map(|()|"stored".to_owned()),
            ("show",3)=>u::asked_at(&home,text(1)).map(|(on,at)|format!("{} {at}",if on{"on"}else{"off"})),
            ("failed",4)=>u::set_failed(&home,text(1),text(3)).map(|()|"stored".to_owned()),
            _=>return usage(),
        };
        match done{Ok(s)=>{println!("RESULT {s}");0}Err(e)=>{println!("RESULT {e}");1}}
    }
    pub fn run()->i32{
        let args:Vec<_>=std::env::args_os().skip(1).collect();
        let Some(command)=args.first().and_then(|a|a.to_str())else{return usage();};
        match (command,args.len()){
            ("measure",2)=>return measure(&args[1]),
            ("prove",10)=>return config(&args[1..10]).map_or_else(usage,prove),
            ("update",6)=>return update(&args[1..]),
            ("update-set",4..=5)=>return update_set(&args[1..]),
            _=>{}
        }
        // One long-lived host for the shell: measure when needed, report the
        // qualification, then wait for work. The shell already asked the owner
        // and passes the confirmed CPU window; it stops the host by closing
        // stdin, and the host shows no window of its own.
        if command=="run"{
            if args.len()!=14{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let qualification=PathBuf::from(&args[10]);
            let parsed=(||Some((args[11].to_str()?.parse::<u64>().ok()?,
                args[12].to_str()?.parse::<u64>().ok()?,args[13].to_str()?.parse::<u64>().ok()?)))();
            let Some((cpu,expiry,memory))=parsed else{return usage();};
            let at=now();
            if cpu==0||cpu>aegis_node_core::admission::JSON_SAFE_MAX||memory==0||
                memory>aegis_node_core::admission::JSON_SAFE_MAX||expiry<=at||
                expiry>aegis_node_core::admission::JSON_SAFE_MAX{return usage();}
            let Ok(host)=WindowsHost::open_installation(i)else{
                println!("RESULT installation_unverified");return 1;};
            if host.install_stage()!=InstallStage::LedgerPresent{println!("RESULT not_connected");return 1;}
            let stopped=stopper();
            let mut calls=RunHost{host,qualification,cpu,expiry,memory,stopped};
            let result=run_contract::drive(&mut calls,now,&mut |line|println!("{line}"));
            return if result==Some("stopped"){0}else{1};
        }
        if command!="connect"||args.len()!=13{return usage();}
        let allocation=(||Some(InitialCpuAllocation{cpu_us:args[10].to_str()?.parse().ok()?,
            expires_at_ms:args[11].to_str()?.parse().ok()?,max_leases:args[12].to_str()?.parse().ok()?}))();
        let Some(allocation)=allocation.filter(|a|a.valid_at(now()))else{return usage();};
        let Some(i)=config(&args[1..10])else{return usage();};
        let Ok(host)=WindowsHost::open_installation(i)else{println!("RESULT installation_unverified");return 1;};
        connect(host,allocation)
    }
    fn usage()->i32{
        eprintln!("aegis-node-windows-host <connect|run|prove> <key-dir> <receipt-dir> <ledger-dir> <worker-dir> <slot-tag-hex> <worker-sha256> <owner-id> <agent-id> <label> [connect: cpu-us expiry-ms max-leases; empty owner-id and agent-id = chosen on the Hub's page | run: qualification-dir cpu-us expiry-ms memory-bytes] | measure <qualification-dir> | update <home> <get-dir> <build-in-use> <slot> <auto|owner> | update-set <home> <build-in-use> <on|off|show|failed> [build]");
        2
    }
    #[cfg(test)]mod tests{
        use super::*;
        #[test]fn tag_and_release_digest_require_exact_nonzero_hex(){
            assert!(hex32(&"0".repeat(64)).is_none());
            assert!(hex32(&"g".repeat(64)).is_none());
            assert!(hex32(&"1".repeat(63)).is_none());
            assert_eq!(hex32(&"12".repeat(32)),Some([0x12;32]));
        }
    }
}
#[cfg(windows)]fn main(){std::process::exit(windows::run());}
#[cfg(not(windows))]fn main(){eprintln!("Windows host unavailable on this platform");std::process::exit(2);}
