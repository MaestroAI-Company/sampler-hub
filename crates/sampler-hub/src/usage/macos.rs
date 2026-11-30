//process trees read pid by pid in the app sandbox
use std::collections::HashMap;
use std::time::Instant;

use super::Load;

//libc has no kinfo_proc on apple
#[repr(C)]
#[derive(Clone, Copy)]
struct KinfoProc {
    _head: [u8; 40],
    pid: i32,
    _middle: [u8; 516],
    ppid: i32,
    _tail: [u8; 84],
}

const _: () = assert!(size_of::<KinfoProc>() == 648);

#[derive(Default)]
pub struct Sandboxed {
    //cpu ticks and when they were read
    previous: HashMap<u32, (u64, Instant)>,
}

impl Sandboxed {
    pub fn measure(&mut self, roots: &[u32], cores: f32) -> Vec<Load> {
        let nanos_per_tick = nanos_per_tick();
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for process in processes() {
            children
                .entry(process.ppid as u32)
                .or_default()
                .push(process.pid as u32);
        }
        let now = Instant::now();
        let mut current = HashMap::new();
        let loads = roots
            .iter()
            .map(|root| {
                let mut load = Load::default();
                let mut stack = vec![*root];
                while let Some(pid) = stack.pop() {
                    if let Some(task) = task(pid) {
                        let ticks = task.pti_total_user + task.pti_total_system;
                        if let Some((before, at)) = self.previous.get(&pid) {
                            let nanos = ticks.saturating_sub(*before) as f64 * nanos_per_tick;
                            let share = nanos / now.duration_since(*at).as_nanos() as f64 * 100.0;
                            load.cpu += share as f32 / cores;
                        }
                        load.memory += task.pti_resident_size;
                        current.insert(pid, (ticks, now));
                    }
                    stack.extend(children.get(&pid).into_iter().flatten());
                }
                load
            })
            .collect();
        self.previous = current;
        loads
    }
}

//sysctl still lists every process in the sandbox
fn processes() -> Vec<KinfoProc> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
    let mut size = 0;
    let null = std::ptr::null_mut();
    unsafe { libc::sysctl(mib.as_mut_ptr(), 3, null, &mut size, null, 0) };
    let mut list = vec![unsafe { std::mem::zeroed::<KinfoProc>() }; size / size_of::<KinfoProc>()];
    let read = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            list.as_mut_ptr().cast(),
            &mut size,
            null,
            0,
        )
    };
    if read != 0 {
        return Vec::new();
    }
    list.truncate(size / size_of::<KinfoProc>());
    list
}

fn task(pid: u32) -> Option<libc::proc_taskinfo> {
    let mut task: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_taskinfo>() as i32;
    let read = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut task).cast(),
            size,
        )
    };
    (read == size).then_some(task)
}

//cpu ticks are mach time units
#[allow(deprecated)]
fn nanos_per_tick() -> f64 {
    let mut timebase = libc::mach_timebase_info { numer: 0, denom: 0 };
    unsafe { libc::mach_timebase_info(&mut timebase) };
    timebase.numer as f64 / timebase.denom as f64
}
