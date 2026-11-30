//cpu and memory of process trees, measured on demand
use std::collections::HashMap;
use std::sync::Mutex;

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Load {
    //share of the whole machine, 0 to 100
    pub cpu: f32,
    pub memory: u64,
}

pub struct Usage {
    system: Mutex<System>,
    cores: f32,
    #[cfg(target_os = "macos")]
    sandboxed: Mutex<macos::Sandboxed>,
}

impl std::fmt::Debug for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Usage")
    }
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            system: Mutex::new(System::new()),
            cores: std::thread::available_parallelism().map_or(1, |n| n.get()) as f32,
            #[cfg(target_os = "macos")]
            sandboxed: Mutex::default(),
        }
    }
}

impl Usage {
    //cpu is averaged since the previous call
    pub fn measure(&self, roots: &[u32]) -> Vec<Load> {
        let mut system = self.system.lock().unwrap();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        //the app sandbox hides the process list
        #[cfg(target_os = "macos")]
        if system.processes().is_empty() {
            return self.sandboxed.lock().unwrap().measure(roots, self.cores);
        }
        let mut children: HashMap<Pid, Vec<Pid>> = HashMap::new();
        for (pid, process) in system.processes() {
            //linux lists threads as child processes
            if process.thread_kind().is_some() {
                continue;
            }
            if let Some(parent) = process.parent() {
                children.entry(parent).or_default().push(*pid);
            }
        }
        roots
            .iter()
            .map(|root| {
                let mut load = Load::default();
                let mut stack = vec![Pid::from_u32(*root)];
                while let Some(pid) = stack.pop() {
                    if let Some(process) = system.process(pid) {
                        load.cpu += process.cpu_usage() / self.cores;
                        load.memory += process.memory();
                    }
                    stack.extend(children.get(&pid).into_iter().flatten());
                }
                load
            })
            .collect()
    }

    //the hub with llama.cpp and every mcp server
    pub fn hub(&self) -> Load {
        self.measure(&[std::process::id()])[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hub_tree_uses_memory() {
        let usage = Usage::default();
        let load = usage.hub();
        assert!(load.memory > 0);
        assert!(
            usage.measure(&[u32::MAX])[0] == Load::default(),
            "a missing process weighs nothing"
        );
    }

    #[cfg(unix)]
    struct Busy(std::process::Child);

    #[cfg(unix)]
    impl Drop for Busy {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(unix)]
    fn counts_a_busy_child(mut measure: impl FnMut(&[u32]) -> Vec<Load>) {
        let busy = Busy(
            std::process::Command::new("sh")
                .args(["-c", "while :; do :; done"])
                .spawn()
                .unwrap(),
        );
        let roots = [std::process::id(), busy.0.id()];
        measure(&roots);
        std::thread::sleep(std::time::Duration::from_millis(500));
        let loads = measure(&roots);
        assert!(loads[1].cpu > 0.0 && loads[1].memory > 0, "{loads:?}");
        assert!(loads[0].cpu >= loads[1].cpu * 0.9, "{loads:?}");
        assert!(loads[0].memory > loads[1].memory, "{loads:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_busy_child_counts_in_the_hub_tree() {
        let usage = Usage::default();
        counts_a_busy_child(|roots| usage.measure(roots));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_sandbox_reads_every_pid_directly() {
        let mut sandboxed = macos::Sandboxed::default();
        assert!(sandboxed.measure(&[u32::MAX], 1.0)[0] == Load::default());
        counts_a_busy_child(|roots| sandboxed.measure(roots, 1.0));
    }
}
