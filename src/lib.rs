#![allow(non_snake_case)]
use std::{
    ffi::{c_void, CStr, CString},
    fs::OpenOptions,
    io::Write,
    ptr,
    sync::{Mutex, OnceLock},
};

use minhook::MinHook;

use winapi::{
    shared::minwindef::{BOOL, DWORD, HINSTANCE, LPVOID, TRUE},
    um::{
        libloaderapi::GetModuleHandleA,
        memoryapi::VirtualQuery,
        winnt::{DLL_PROCESS_ATTACH, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ},
    },
};

// =========================================================================
// 1. Потокобезопасное логирование в файл
// =========================================================================

static LOG_MUTEX: Mutex<()> = Mutex::new(());

fn log_to_file(msg: &str) {
    if let Ok(_guard) = LOG_MUTEX.lock() {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open("arma_fix.log")
        // Лог будет сохранен в папке с игрой
        {
            let _ = writeln!(file, "[LOG] {}", msg);
        }
    }
}

macro_rules! log {
    ($($arg:tt)*) => {{
        let msg = format!($($arg)*);
        log_to_file(&msg);
    }};
}

// =========================================================================
// 2. Типы и Константы Libcurl
// =========================================================================

type CURL = *mut c_void;

type CurlEasySetoptFn = unsafe extern "C" fn(CURL, u32, *const c_void) -> i32;

static ORIGINAL: OnceLock<CurlEasySetoptFn> = OnceLock::new();

// В библиотеке libcurl опция CURLOPT_URL имеет числовой идентификатор 10002
const CURLOPT_URL: u32 = 10002;

// Сигнатура функции curl_easy_setopt
const CURL_PATTERN: &[u8] = &[
    0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20, 0x48, 0x83,
    0xEC, 0x28, 0x48, 0x85, 0xC9,
];

// =========================================================================
// 3. Сканер памяти (AOB Scan)
// =========================================================================

fn find_pattern(data: *const u8, size: usize, pattern: &[u8]) -> Option<usize> {
    unsafe {
        let bytes = std::slice::from_raw_parts(data, size);

        for i in 0..(size - pattern.len()) {
            if &bytes[i..i + pattern.len()] == pattern {
                return Some(data as usize + i);
            }
        }
    }
    None
}

fn find_curl_easy_setopt() -> Option<*mut c_void> {
    unsafe {
        let base = GetModuleHandleA(ptr::null()) as usize;

        if base == 0 {
            log!("Не удалось получить базовый адрес модуля (base == 0)");
            return None;
        }

        log!("Базовый адрес процесса: 0x{:X}", base);

        let mut address = base;

        // Сканируем виртуальную память процесса (до 200 MB)
        for _ in 0..0x20000 {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();

            if VirtualQuery(
                address as _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
            {
                break;
            }

            if mbi.State == winapi::um::winnt::MEM_COMMIT && mbi.Protect == PAGE_EXECUTE_READ {
                if let Some(found) =
                    find_pattern(mbi.BaseAddress as *const u8, mbi.RegionSize, CURL_PATTERN)
                {
                    log!("Сигнатура curl_easy_setopt найдена: 0x{:X}", found);
                    return Some(found as *mut c_void);
                }
            }

            address += mbi.RegionSize;
        }
    }

    log!("Ошибка: сигнатура curl_easy_setopt не найдена в памяти");
    None
}

// =========================================================================
// 4. Функция-перехватчик (Detour) с подменой URL
// =========================================================================

unsafe extern "C" fn curl_detour(curl: CURL, option: u32, value: *const c_void) -> i32 {
    let mut final_value = value;
    let _new_url_cstring: CString; // Фиксирует память подмененной строки на время вызова

    // Проверяем, устанавливает ли вызов URL и не пуст ли указатель
    if option == CURLOPT_URL && !value.is_null() {
        let c_str = CStr::from_ptr(value as *const i8);

        if let Ok(url_str) = c_str.to_str() {
            // Ищем запросы к официальному API или эндпоинту токенов
            if url_str.contains("/user/api/v2.0/game-identity/token")
                || url_str.contains("bistudio.com")
            {
                log!("Перехвачен оригинальный URL: {}", url_str);

                // Подменяем адреса Bohemia Interactive на сторонний/кастомный сервер
                let modified_url = url_str
                    .replace(
                        "https://api-ar-id.bistudio.com",
                        "http://api-arma.strikearena.ru:6122",
                    )
                    .replace(
                        "https://api-ar-game.bistudio.com",
                        "http://api-arma.strikearena.ru:6122",
                    )
                    .replace(
                        "https://api-ar-gc.bistudio.com",
                        "http://api-arma.strikearena.ru:6122",
                    )
                    .replace(
                        "https://api-ar-workshop.bistudio.com",
                        "http://api-arma.strikearena.ru:6122",
                    );

                log!("URL успешно подменен на: {}", modified_url);

                if let Ok(c_string) = CString::new(modified_url) {
                    _new_url_cstring = c_string;
                    final_value = _new_url_cstring.as_ptr() as *const c_void;
                }
            }
        }
    }

    // Передаем управление в оригинальную функцию libcurl
    if let Some(original) = ORIGINAL.get() {
        return original(curl, option, final_value);
    }

    -1
}

// =========================================================================
// 5. Инициализация MinHook
// =========================================================================

pub fn init_hook() {
    log!("Запуск инициализации сетевого патча...");

    unsafe {
        let target = match find_curl_easy_setopt() {
            Some(x) => x,
            None => {
                log!("Поиск функции завершился неудачей. Завершение.");
                return;
            }
        };

        let trampoline = match MinHook::create_hook(target, curl_detour as _) {
            Ok(x) => x,
            Err(e) => {
                log!("Ошибка создания хука MinHook: {:?}", e);
                return;
            }
        };

        let original: CurlEasySetoptFn = std::mem::transmute(trampoline);

        if ORIGINAL.set(original).is_err() {
            log!("Ошибка сохранения оригинальной функции в OnceLock");
        }

        if let Err(e) = MinHook::enable_all_hooks() {
            log!("Ошибка активации хуков MinHook: {:?}", e);
        } else {
            log!("Сетевой патч успешно активирован!");
        }
    }
}

// =========================================================================
// 6. Точка входа Windows DLL
// =========================================================================

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(
    _hinst_dll: HINSTANCE,
    fdw_reason: DWORD,
    _lpv_reserved: LPVOID,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        log!("DLL заинжектирована в процесс (DLL_PROCESS_ATTACH)");

        // Вызываем инициализацию в отдельном потоке во избежание Loader Lock
        std::thread::spawn(|| {
            init_hook();
        });
    }

    TRUE
}
