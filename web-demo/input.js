const keys = new Map();

function add(first, codes) {
    codes.split(" ").forEach((code, index) => keys.set(code, first + index));
}

add(0x01, "Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab");
add(0x10, "KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft");
add(0x1e, "KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash");
add(0x2c, "KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock");
add(0x3b, "F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal");
add(0x57, "F11 F12");
for (const [code, value] of Object.entries({
    NumpadEnter: 0x9c, ControlRight: 0x9d, NumpadDivide: 0xb5, AltRight: 0xb8,
    Home: 0xc7, ArrowUp: 0xc8, PageUp: 0xc9, ArrowLeft: 0xcb, ArrowRight: 0xcd,
    End: 0xcf, ArrowDown: 0xd0, PageDown: 0xd1, Insert: 0xd2, Delete: 0xd3,
    MetaLeft: 0xdb, MetaRight: 0xdc, ContextMenu: 0xdd, PrintScreen: 0xb7,
    Pause: 0xc6, IntlBackslash: 0x56,
})) keys.set(code, value);

const labels = {
    Escape: "Esc", ControlLeft: "Left Ctrl", ControlRight: "Right Ctrl",
    ShiftLeft: "Left Shift", ShiftRight: "Right Shift", AltLeft: "Left Alt",
    AltRight: "Right Alt", MetaLeft: "Left Meta / Windows", MetaRight: "Right Meta / Windows",
    ArrowUp: "↑", ArrowDown: "↓", ArrowLeft: "←", ArrowRight: "→",
    Backquote: "`", BracketLeft: "[", BracketRight: "]", Backslash: "\\",
    Semicolon: ";", Quote: "'", Comma: ",", Period: ".", Slash: "/", Minus: "-", Equal: "=",
};

function label(code) {
    return labels[code] ?? code.replace(/^Key|^Digit/, "").replace(/^Numpad/, "Numpad ");
}

export function setupInput({ screen, viewer, getModule, isReady }) {
    const capture = document.getElementById("capture");
    const fullscreen = document.getElementById("fullscreen");
    const form = document.getElementById("key-form");
    const select = document.getElementById("key");
    const status = document.getElementById("input-status");
    const modifiers = [["ctrl", "ControlLeft"], ["alt", "AltLeft"], ["shift", "ShiftLeft"], ["meta", "MetaLeft"]];
    const pressed = new Set();
    let buttons = 0;
    const report = (message) => { status.textContent = message; };
    const ready = () => isReady() && !!getModule()?._qemu_input_send_key;
    const sendKey = (code, down) => getModule()._qemu_input_send_key(code, down);
    const sendMouse = (dx, dy, dz, mask) => {
        const module = getModule();
        if (isReady() && module?._qemu_input_send_mouse) module._qemu_input_send_mouse(dx, dy, dz, mask);
    };
    function release() {
        const module = getModule();
        for (const code of pressed) module?._qemu_input_send_key?.(code, 0);
        pressed.clear();
        if (buttons) sendMouse(0, 0, 0, 0);
        buttons = 0;
    }
    function unlock() {
        release();
        if (document.pointerLockElement === screen) document.exitPointerLock();
    }
    for (const code of keys.keys()) {
        const option = document.createElement("option");
        option.value = code;
        option.textContent = label(code);
        select.append(option);
    }
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (!ready()) return report("Start the virtual machine first.");
        release();
        const codes = [...new Set([
            ...modifiers.filter(([id]) => document.getElementById(id).checked).map(([, code]) => keys.get(code)),
            keys.get(select.value),
        ].filter((code) => code !== undefined))];
        for (const code of codes) sendKey(code, 1);
        for (const code of codes.reverse()) sendKey(code, 0);
        report("Keys sent to AETERNA.");
    });
    screen.tabIndex = 0;
    screen.addEventListener("click", () => screen.focus());
    for (const type of ["keydown", "keyup"]) {
        screen.addEventListener(type, (event) => {
            const code = keys.get(event.code);
            if (code === undefined || !ready()) return;
            if (event.code === "Escape" && document.pointerLockElement === screen) {
                if (type === "keydown") unlock();
                return;
            }
            event.preventDefault();
            if (type === "keydown" && !pressed.has(code)) {
                pressed.add(code);
                sendKey(code, 1);
            } else if (type === "keyup" && pressed.delete(code)) {
                sendKey(code, 0);
            }
        }, true);
    }
    screen.addEventListener("blur", release);
    window.addEventListener("blur", release);
    document.addEventListener("visibilitychange", () => { if (document.hidden) unlock(); });
    capture.addEventListener("click", async () => {
        if (document.pointerLockElement === screen) return unlock();
        if (!isReady()) return report("Start the virtual machine first.");
        if (!screen.requestPointerLock) return report("This browser does not support mouse capture.");
        screen.focus();
        try { await screen.requestPointerLock(); }
        catch { report("Mouse capture was blocked by the browser."); }
    });
    document.addEventListener("pointerlockchange", () => {
        if (document.pointerLockElement === screen) {
            screen.focus();
            capture.textContent = "Release mouse";
            report("Mouse captured. Press Esc to release it.");
        } else {
            release();
            capture.textContent = "Capture mouse";
            report("Mouse released.");
        }
    });
    document.addEventListener("pointerlockerror", () => report("Mouse capture was blocked by the browser."));
    document.addEventListener("mousemove", (event) => {
        if (document.pointerLockElement !== screen && event.target !== screen) return;
        buttons = event.buttons;
        sendMouse(event.movementX, event.movementY, 0, buttons);
    });
    for (const type of ["mousedown", "mouseup"]) {
        document.addEventListener(type, (event) => {
            if (document.pointerLockElement !== screen && event.target !== screen
                && !(type === "mouseup" && buttons)) return;
            event.preventDefault();
            if (type === "mousedown") screen.focus();
            buttons = event.buttons;
            sendMouse(0, 0, 0, buttons);
        });
    }
    document.addEventListener("contextmenu", (event) => {
        if (isReady() && (document.pointerLockElement === screen || event.target === screen)) event.preventDefault();
    });
    document.addEventListener("wheel", (event) => {
        if (!isReady() || (document.pointerLockElement !== screen && event.target !== screen)) return;
        event.preventDefault();
        sendMouse(0, 0, -Math.sign(event.deltaY), buttons);
    }, { passive: false });
    fullscreen.addEventListener("click", async () => {
        try {
            if (document.fullscreenElement === viewer) await document.exitFullscreen();
            else if (viewer.requestFullscreen) await viewer.requestFullscreen();
            else report("This browser does not support fullscreen.");
        } catch { report("Fullscreen was blocked by the browser."); }
    });
    document.addEventListener("fullscreenchange", () => {
        const active = document.fullscreenElement === viewer;
        fullscreen.textContent = active ? "Exit fullscreen" : "Fullscreen";
        if (!active) unlock();
    });
}
