#![no_std]

#[no_mangle]
pub extern "C" fn price(units: i32, fee: i32) -> i32 { units * 3 + fee }

#[no_mangle]
pub extern "C" fn discount(total: i32) -> i32 {
    if total >= 50 { total - 7 } else { total }
}

#[no_mangle]
pub extern "C" fn points(days: i32) -> i32 {
    (0..days).map(|day| day % 4 + 1).sum()
}
