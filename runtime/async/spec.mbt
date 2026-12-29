///|
#derive(Debug, Eq)
pub(all) suberror DriverError {
  Core(@rtc.RtcError)
  BackpressureExceeded
  Cancelled
  Closed
  Io(String)
}

///|
/// The concrete driver and stream types are implemented in `driver.mbt`.
