//! TEST-ONLY interactive Windows host entry. Owner-supplied installation
//! inputs are not a signed manifest or local work authority. No secrets in
//! argv: slot tag and package SHA256 are identifiers, not private keys.
//! No installer, automatic retries, service, task registration or execution.
#[cfg(windows)]
mod windows{
    use aegis_node_connect_adapter::windows_host::{WindowsHost,WindowsInstallation,PairCancellation,HostError,InitialCpuAllocation};
    use std::{ffi::c_void,path::PathBuf,ptr,sync::mpsc,time::{Duration,SystemTime,UNIX_EPOCH}};
    type H=*mut c_void;
    #[repr(C)] struct Point{x:i32,y:i32}
    #[repr(C)] struct Msg{window:H,message:u32,wparam:usize,lparam:isize,time:u32,point:Point,private:u32}
    #[link(name="user32")]
    extern "system"{
        fn CreateWindowExW(ex:u32,class:*const u16,name:*const u16,style:u32,
            x:i32,y:i32,w:i32,h:i32,parent:H,menu:H,instance:H,param:H)->H;
        fn DestroyWindow(window:H)->i32;
        fn SetWindowTextW(window:H,text:*const u16)->i32;
        fn IsWindow(window:H)->i32;
        fn ShowWindow(window:H,command:i32)->i32;
        fn UpdateWindow(window:H)->i32;
        fn PeekMessageW(msg:*mut Msg,window:H,min:u32,max:u32,remove:u32)->i32;
        fn TranslateMessage(msg:*const Msg)->i32;
        fn DispatchMessageW(msg:*const Msg)->isize;
        fn MessageBoxW(window:H,text:*const u16,title:*const u16,kind:u32)->i32;
    }
    #[link(name="kernel32")]
    extern "system"{fn GetModuleHandleW(name:*const u16)->H;}
    fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
    fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).ok()
        .and_then(|d|u64::try_from(d.as_millis()).ok()).unwrap_or(0)}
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
    // This top-level window belongs to the host process (unlike a Windows
    // Terminal HWND). Keep message processing on the creating thread while
    // the existing bounded pairing transaction runs on a worker thread.
    fn pair(mut host:WindowsHost,allocation:Option<InitialCpuAllocation>,resume:bool)->i32{
        let initial=allocation.is_some();
        let class=wide("STATIC");let title=wide("AEGIS Node - TEST ONLY");
        let hwnd=unsafe{CreateWindowExW(0,class.as_ptr(),title.as_ptr(),
            0x00C00000,100,100,460,140,ptr::null_mut(),ptr::null_mut(),
            GetModuleHandleW(ptr::null()),ptr::null_mut())};
        if hwnd.is_null(){return 1;}
        unsafe{ShowWindow(hwnd,5);UpdateWindow(hwnd);}
        let text=wide(if resume{
            "Continue the original protected device only if no prior token exchange occurred and no receipt or ledger was deleted. Confirm the original installation and allocation. No work will run."
        }else if initial{
            "Create a new protected device identity and initial local CPU allocation, then authorize in the system browser. No work will run. A partial install is preserved."
        }else{"Complete consent in the system browser. This window shows the result. No work will run."});
        if unsafe{MessageBoxW(hwnd,text.as_ptr(),title.as_ptr(),0x1|0x40)}!=1{
            unsafe{DestroyWindow(hwnd);}return 2;
        }
        let (send,recv)=mpsc::sync_channel(1);let own=hwnd as usize;
        let cancel=PairCancellation::new();let worker_cancel=cancel.clone();
        let waiting=wide("AEGIS Node - waiting for browser (close to cancel)");
        let finishing=wide("AEGIS Node - finishing exchange; please do not close");
        let cancelling=wide("AEGIS Node - cancelling before exchange");
        unsafe{SetWindowTextW(hwnd,waiting.as_ptr());}
        let task=std::thread::spawn(move||{
            let result=match allocation{
                Some(a) if resume=>host.resume_unpaired_install(own,a,now,&worker_cancel),
                Some(a)=>host.install_and_pair(own,a,now,&worker_cancel),
                None=>host.pair_cancellable(own,now,&worker_cancel).map(|_|())
            };
            let _=send.send(result);
        });
        let result=loop{
            match recv.try_recv(){Ok(result)=>break result,Err(mpsc::TryRecvError::Disconnected)=>break Err(HostError::PairingUnverified),
                Err(mpsc::TryRecvError::Empty)=>{}}
            let mut msg:Msg=unsafe{std::mem::zeroed()};
            while unsafe{PeekMessageW(&mut msg,ptr::null_mut(),0,0,1)}!=0{
                // WM_CLOSE on our window and WM_QUIT mean cancel while
                // waiting. After exchange starts keep the window/worker
                // alive until the durable result is known.
                if (msg.window==hwnd&&msg.message==0x10)||msg.message==0x12{
                    cancel.cancel();
                    continue;
                }
                unsafe{TranslateMessage(&msg);DispatchMessageW(&msg);}
            }
            if unsafe{IsWindow(hwnd)}==0{cancel.cancel();}
            else if cancel.finishing(){unsafe{SetWindowTextW(hwnd,finishing.as_ptr());}}
            else if cancel.cancelled(){unsafe{SetWindowTextW(hwnd,cancelling.as_ptr());}}
            std::thread::sleep(Duration::from_millis(15));
        };
        let joined=task.join().is_ok();let ok=result.is_ok()&&joined;
        let cancelled=joined&&matches!(result,Err(HostError::Cancelled));
        let message=wide(if ok&&initial{"Initial device and ledger saved. Execution disabled."}
            else if ok{"Pairing saved. Run status to verify live node status. Execution disabled."}
            else if cancelled&&initial{"Cancelled before exchange. A protected device may already exist. Reconcile partial installation; do not repeat initialization."}
            else if cancelled{"Cancelled before token exchange. No local pairing receipt was created."}
            else{"Pairing unverified. Reconcile with your Commander before retrying."});
        let parent=if unsafe{IsWindow(hwnd)}!=0{hwnd}else{ptr::null_mut()};
        unsafe{MessageBoxW(parent,message.as_ptr(),title.as_ptr(),if ok||cancelled{0x40}else{0x30});
            if !parent.is_null(){DestroyWindow(parent);}}
        if ok{0}else if cancelled{2}else{1}
    }
    pub fn run()->i32{
        let args:Vec<_>=std::env::args_os().skip(1).collect();
        let Some(command)=args.first().and_then(|a|a.to_str())else{return usage();};
        // Local-only script helpers; no remote action or execution authority.
        if command=="prepare-trial-evidence"{
            if args.len()!=2{return usage();}
            return if aegis_node_core::device::windows_runtime::prepare_owner_trial_evidence(&PathBuf::from(&args[1])){
                0
            }else{eprintln!("evidence_root_unverified; preserve partial state");1};
        }
        if command=="prepare-trial-file"{
            if args.len()!=3{return usage();}
            let Some(name)=args[2].to_str()else{return usage();};
            return if aegis_node_core::device::windows_runtime::prepare_owner_trial_file(&PathBuf::from(&args[1]),name){
                0
            }else{eprintln!("trial_file_unverified; preserve partial state");1};
        }
        if command=="prepare-owner-root"{
            if args.len()!=2{return usage();}
            let root=PathBuf::from(&args[1]);
            let title=wide("AEGIS Node - prepare private test workspace");
            let text=wide("Create a NEW private local NTFS workspace for the verified Windows trial? Existing paths and ACLs will not be changed. No enrollment or work.");
            if unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)}!=1{return 2;}
            return if aegis_node_core::device::windows_runtime::prepare_owner_trial_workspace(&root){
                println!("private_workspace_prepared=true execution_enabled=false");0
            }else{eprintln!("workspace_unverified; preserve partial state and reconcile");1};
        }
        if !matches!(command,"pair"|"install-pair"|"resume-pair"|"renew-allocation"|"status"|"install-check"|"activation-check"|"trial-report"|"event-wake"|"event-drain"|"event-stream"|"turn-preflight"|"recover-claim"|"recover-return"|"settle-return"|"consent-init"|"consent-reauthorize"|"consent-stop"){return usage();}
        // No installation guard, Worker image, ledger, credential exchange
        // or network access is required to stop the canonical generation.
        if command=="consent-stop"{
            if args.len()!=5{return usage();}
            let receipt=PathBuf::from(&args[1]);
            let Some(slot)=args[2].to_str().and_then(hex32)else{return usage();};
            let (Some(owner),Some(agent))=(args[3].to_str(),args[4].to_str())else{return usage();};
            return match WindowsHost::stop_owner_consent(&receipt,&slot,owner,agent){
                Ok(())=>{println!("owner_consent_stopped=true generation_irreversible=true execution_enabled=false");0},
                Err(_)=>{eprintln!("stop_unverified; close the active owner host and reconcile");1}
            };
        }
        if matches!(command,"consent-init"|"consent-reauthorize"){
            if args.len()!=12{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let Ok(mut host)=WindowsHost::open_installation(i)else{eprintln!("installation_unverified");return 1;};
            let reauthorize=command=="consent-reauthorize";
            let parsed=(||Some((args[10].to_str()?.parse::<u64>().ok()?,args[11].to_str()?.parse::<u64>().ok()?)))();
            let Some((cpu,expiry))=parsed else{return usage();};
            let result=host.create_owner_consent(reauthorize,cpu,expiry,|cpu,expiry|{
                let title=wide("AEGIS Node - local CPU consent (TEST ONLY)");
                let action=if reauthorize{"Reauthorize after the prior generation was stopped and all work reconciled."}else{"Authorize the first local policy."};
                let text=wide(&format!("{action} CPU ceiling {cpu} microseconds, expires {expiry} UTC epoch ms. Original ledger and Hub permissions remain binding. Stop permanently revokes this generation. No work is activated."));
                let confirmed=unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)};
                confirmed==1
            },now);
            return match result{
                Ok(())=>{println!("owner_consent_saved=true execution_enabled=false");0},
                Err(HostError::Cancelled)=>2,
                Err(_)=>{eprintln!("owner_consent_unverified execution_enabled=false");1}
            };
        }
        if command=="trial-report"{
            if args.len()!=11{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let evidence=PathBuf::from(&args[10]);
            let title=wide("AEGIS Node - report trial evidence");
            let text=wide("Send only the verified package and CPU qualification hashes to the Hub for staff review? Capacity remains unknown. No work activation.");
            if unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)}!=1{return 2;}
            let Ok(mut host)=WindowsHost::open_installation(i)else{return 1;};
            return match host.report_trial(&evidence,now){
                Ok((m,a))=>{println!("trial_evidence_recorded=true build_manifest_sha256={m} qualification_aggregate_sha256={a} execution_enabled=false");0},
                Err(_)=>{eprintln!("trial_evidence_unverified; do not retry automatically");1}
            };
        }
        if command=="event-stream"{
            if args.len()!=13{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let evidence=PathBuf::from(&args[10]);
            let Some(memory)=args[11].to_str().and_then(|s|s.parse::<u64>().ok())else{return usage();};
            let Some(expiry)=args[12].to_str().and_then(|s|s.parse::<u64>().ok())else{return usage();};
            if memory==0||expiry<=now()||expiry>aegis_node_core::admission::JSON_SAFE_MAX{return usage();}
            let title=wide("AEGIS Node - approved event stream");
            let text=wide("Start one event-driven session? Only addressed eligible work, matching staff approval, protected local consent and existing resource allocation may run. Use consent-stop to stop; reconnect occurs only after a real network change or one bounded retry of an established connection failure.");
            if unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)}!=1{return 2;}
            let Ok(mut host)=WindowsHost::open_installation(i)else{return 1;};
            let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
                owner_cpu_us:aegis_node_core::admission::JSON_SAFE_MAX,memory_bytes:memory,
                rate_basis_points:0,processors:0,observe_stop_us:0,burst_accounting_us:0,measured_at_ms:0,
                qualification_expires_at_ms:expiry,consent_expires_at_ms:expiry};
            return match host.run_event_stream(&evidence,limits,Default::default(),now,||true){
                Ok(v)=>{println!("event_stream_ended={v:?}");if v==aegis_node_connect_adapter::windows_host::WakeResult::ReconcileRequired{3}else{0}},
                Err(_)=>{eprintln!("event_stream_unverified; preserve cursor; no retry of uncertain work");1}
            };
        }
        if matches!(command,"event-wake"|"event-drain"){
            // Diagnostic/supervised entry: the hint is only a sequence,
            // not an execution grant. Actual stream integration is separate.
            if args.len()!=14{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let evidence=PathBuf::from(&args[10]);
            let parsed=(||Some((args[11].to_str()?.parse::<u64>().ok()?,
                args[12].to_str()?.parse::<u64>().ok()?,args[13].to_str()?.parse::<u64>().ok()?)))();
            let Some((hint,memory,expiry))=parsed else{return usage();};
            if hint==0||memory==0||expiry<=now()||expiry>aegis_node_core::admission::JSON_SAFE_MAX{return usage();}
            let title=wide("AEGIS Node - supervised approved event");
            let text=wide(if command=="event-drain"{"Process a bounded slice of addressed events through this sequence only, subject to the existing staff approval, actual qualification, allocation and protected consent? Missions may be claimed and executed. Stop remains independent."}else{"Process this addressed event only if staff approval, actual qualification, original allocation and protected consent all match? A mission may be claimed and executed. Stop remains independent."});
            if unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)}!=1{return 2;}
            let Ok(mut host)=WindowsHost::open_installation(i)else{return 1;};
            let limits=aegis_node_core::device::windows_runtime::FixedTurnLimits{
                owner_cpu_us:aegis_node_core::admission::JSON_SAFE_MAX,memory_bytes:memory,
                rate_basis_points:0,processors:0,observe_stop_us:0,burst_accounting_us:0,measured_at_ms:0,
                qualification_expires_at_ms:expiry,consent_expires_at_ms:expiry};
            let result=if command=="event-drain"{host.wake_batch(&evidence,Some(hint),8,limits,Default::default(),now,||true)}else{host.wake_once(&evidence,Some(hint),limits,Default::default(),now,||true)};
            return match result{
                Ok(v)=>{println!("event_turn={v:?}");match v{
                    aegis_node_connect_adapter::windows_host::WakeResult::Confirmed{..}|
                    aegis_node_connect_adapter::windows_host::WakeResult::AlreadyConfirmed=>0,_=>3}},
                Err(_)=>{eprintln!("event_turn_unverified; preserve original state");1}
            };
        }
        if command=="activation-check"{
            if args.len()!=11{return usage();}
            let Some(i)=config(&args[1..10])else{return usage();};
            let evidence=PathBuf::from(&args[10]);
            let Ok(mut host)=WindowsHost::open_installation(i)else{eprintln!("installation_unverified");return 1;};
            return match host.inspect_activation(&evidence,now){
                Ok(true)=>{println!("activation_evidence_matched=true execution_enabled=false");0},
                Ok(false)=>{println!("activation_evidence_matched=false execution_enabled=false");3},
                Err(_)=>{eprintln!("activation_evidence_unverified execution_enabled=false");1}
            };
        }
        let allocation=if matches!(command,"install-pair"|"resume-pair"|"renew-allocation"){
            if args.len()!=13{return usage();}
            let parsed=(||Some(InitialCpuAllocation{cpu_us:args[10].to_str()?.parse().ok()?,
                expires_at_ms:args[11].to_str()?.parse().ok()?,max_leases:args[12].to_str()?.parse().ok()?}))();
            let Some(a)=parsed else{return usage();};
            if !a.valid_at(now()){return usage();}
            Some(a)
        }else{None};
        let issue=if matches!(command,"turn-preflight"|"recover-return"|"settle-return"){
            if args.len()!=11{return usage();}
            match args[10].to_str(){Some(v)=>Some(v),None=>return usage()}
        }else{if !matches!(command,"install-pair"|"resume-pair"|"renew-allocation")&&args.len()!=10{return usage();}None};
        let Some(i)=config(&args[1..10])else{return usage();};
        let Ok(mut host)=WindowsHost::open_installation(i)else{eprintln!("installation_unverified");return 1;};
        if command=="install-check"{
            println!("private_roots_and_worker_hash_verified=true local_install_stage={:?} execution_enabled=false",host.install_stage());
            return 0;
        }
        if matches!(command,"pair"|"install-pair"|"resume-pair"){return pair(host,allocation,command=="resume-pair");}
        if command=="renew-allocation"{
            let Some(a)=allocation else{return usage();};
            let result=host.renew_owner_allocation(a,|v|{
                let title=wide("AEGIS Node - renew existing allocation (TEST ONLY)");
                let text=wide(&format!("Authorize a new local allocation of {} CPU microseconds, expiry {} UTC epoch ms, {} lease slots. Only after the original period and leases end with verified reconciliation. Existing ledger and identity retained. No worker will run.",
                    v.cpu_us,v.expires_at_ms,v.max_leases));
                let confirmed=unsafe{MessageBoxW(ptr::null_mut(),text.as_ptr(),title.as_ptr(),0x1|0x30|0x100)};
                confirmed==1
            },now);
            return match result{
                Ok(())=>{println!("allocation_renewed=true original_history_retained=true execution_enabled=false");0},
                Err(HostError::Cancelled)=>2,
                Err(_)=>{eprintln!("allocation_renewal_unverified existing_data_preserved=true execution_enabled=false");1}
            };
        }
        if command=="recover-claim"{
            return match host.recover_claim_receipt(now){
                Ok(aegis_node_connect_adapter::windows_host::ClaimReceipt::Unknown)=>{
                    println!("claim_receipt=unknown original_hold_retained=true execution_enabled=false");3
                },
                Ok(aegis_node_connect_adapter::windows_host::ClaimReceipt::Claimed(_))=>{
                    println!("claim_receipt=verified original_hold_retained=true execution_enabled=false");0
                },
                Err(_)=>{eprintln!("claim_receipt_unverified original_hold_retained=true execution_enabled=false");1}
            };
        }
        if matches!(command,"recover-return"|"settle-return"){
            let Some(lease)=issue else{return usage();};
            let record=command=="settle-return";
            let result=if record{host.settle_return_receipt(lease,now)}
                else{host.recover_return_receipt(lease,now)};
            return match result{
                Ok(aegis_node_connect_adapter::windows_host::ReturnState::Unknown)=>{
                    println!("return_receipt=unknown candidate_retained=true execution_enabled=false");3
                },
                Ok(aegis_node_connect_adapter::windows_host::ReturnState::SubmittedForReview)=>{
                    println!("return_receipt=submitted_for_review local_receipt_recorded={} candidate_retained=true execution_enabled=false",record);0
                },
                Err(_)=>{eprintln!("return_receipt_unverified candidate_retained=true execution_enabled=false");1}
            };
        }
        // Actual local power observation; diagnostic only. The runtime
        // must keep the recovery latch and resample during actual work.
        let power_policy=aegis_node_core::windows_power::ContinuousPowerPolicy::default();
        let power=aegis_node_core::windows_power::PowerRecovery::default()
            .check(power_policy,aegis_node_core::windows_power::observe());
        println!("continuous_default=true owner_battery_minimum=unset power_gate={:?} execution_enabled=false",power);
        // Fresh node state and installed worker/ledger, never claim or
        // submit. No IDs, filesystem paths, slot tags or credentials printed.
        match host.inspect_selected(issue,now,20_000){
            Ok(v)=>{
                println!("node_status_verified=true worker={:?} recovery={:?} execution_enabled=false",v.worker,v.recovery);
                if command=="turn-preflight"{
                    println!("exact_mission_read_verified={} turn=blocked_pending_hub_bounded_cpu_contract",v.selected.is_some());
                    return 3;
                }
                0
            }
            Err(_)=>{eprintln!("node_status_unverified execution_enabled=false");1}
        }
    }
    fn usage()->i32{
        eprintln!("TEST ONLY: aegis-node-windows-host <install-check|install-pair|resume-pair|renew-allocation|pair|status|activation-check|trial-report|event-wake|event-drain|event-stream|turn-preflight|recover-claim|recover-return|settle-return|consent-init|consent-reauthorize> <key-dir> <receipt-dir> <ledger-dir> <worker-dir> <slot-tag-hex> <worker-sha256> <owner-id> <agent-id> <label> [evidence-dir for activation-check/trial-report | evidence-dir hint-seq memory-bytes expiry-ms for event-wake/event-drain | evidence-dir memory-bytes expiry-ms for event-stream | issue-id for turn-preflight | lease-id for recover-return/settle-return | cpu-us expiry-ms max-leases for install-pair/resume-pair/renew-allocation | cpu-us expiry-ms for consent-init/consent-reauthorize] OR consent-stop <receipt-dir> <slot-tag-hex> <owner-id> <agent-id> OR prepare-owner-root <new-workspace> OR prepare-trial-evidence <new-evidence-dir> OR prepare-trial-file <private-dir> <fixed-trial-name>");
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
