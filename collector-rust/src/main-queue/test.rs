#[cfg(target_os = "macos")]
fn main() {
    use core_foundation::{base::TCFType, runloop::CFRunLoop, string::CFString};
    use objc2_foundation::run_on_main;
    use std::{
        thread,
        time::{Duration, Instant},
    };

    let main_id = thread::current().id();
    assert_eq!(run_on_main(|_| thread::current().id()), main_id);
    let worker = thread::spawn(|| {
        let mut calls = 0;
        let value = String::from("result");
        let result = run_on_main(|_| {
            calls += 1;
            (thread::current().id(), value)
        });
        assert_eq!(calls, 1);
        result
    });

    let mode = CFString::new("kCFRunLoopDefaultMode");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !worker.is_finished() {
        assert!(Instant::now() < deadline, "main queue did not complete");
        CFRunLoop::run_in_mode(mode.as_concrete_TypeRef(), Duration::from_millis(10), true);
    }
    assert_eq!(worker.join().unwrap(), (main_id, String::from("result")));
}

#[cfg(not(target_os = "macos"))]
fn main() {}
