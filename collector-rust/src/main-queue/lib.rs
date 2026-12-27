//! Only the synchronous main queue operation used by objc2-foundation 0.2.2.
#![forbid(unsafe_code)]

pub struct Queue(&'static dispatch2::DispatchQueue);

impl Queue {
    pub fn main() -> Self {
        Self(dispatch2::DispatchQueue::main())
    }

    // objc2-foundation handles callers already on the main thread. Other
    // callers need a return value and may borrow data until dispatch completes.
    pub fn exec_sync<T: Send>(&self, task: impl FnOnce() -> T + Send) -> T {
        let mut output = None;
        self.0.exec_sync(|| output = Some(task()));
        output.expect("synchronous main queue task did not run")
    }
}
