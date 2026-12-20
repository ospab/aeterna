#[no_mangle]
pub extern "C" fn score(x: i32, y: i32) -> i32 {
    (x + 2) * y - 3 - 1
}
