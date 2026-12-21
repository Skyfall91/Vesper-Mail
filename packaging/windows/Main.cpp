#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <wrl.h>
#include <wrl/client.h>
#include <WebView2.h>
#include <string>
#include <vector>

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;

extern "C" __declspec(dllimport) int __cdecl vesper_setup_local(const char *, const char *, const char *);
extern "C" __declspec(dllimport) void *__cdecl vesper_service_start(const char *);
extern "C" __declspec(dllimport) void __cdecl vesper_service_stop(void *);

constexpr int MailboxNameId = 101, PasswordId = 102, CreateId = 103;
constexpr int VesperIconId = 201;
static bool germanLocale() { return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_GERMAN; }
static const wchar_t *localized(const wchar_t *english, const wchar_t *german) { return germanLocale() ? german : english; }
struct AppState {
    HWND window{};
    std::wstring dataDirectory;
    std::wstring webviewDirectory;
    void *service{};
    ComPtr<ICoreWebView2Controller> controller;
    ComPtr<ICoreWebView2> webview;
};

static std::string toUtf8(const std::wstring &value) {
    if (value.empty()) return {};
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), (int)value.size(), nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) return {};
    std::string result((size_t)bytes, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), (int)value.size(), result.data(), bytes, nullptr, nullptr);
    return result;
}

static std::wstring readControl(HWND window, int id) {
    HWND control = GetDlgItem(window, id);
    int length = GetWindowTextLengthW(control);
    std::wstring value((size_t)length + 1, L'\0');
    if (length) GetWindowTextW(control, value.data(), length + 1);
    value.resize((size_t)length);
    return value;
}

static void showSetup(HWND window, const wchar_t *message = L"") {
    RECT client{};
    GetClientRect(window, &client);
    const int x = max(32, (client.right - 520) / 2);
    CreateWindowW(L"STATIC", L"Vesper Mail", WS_CHILD | WS_VISIBLE, x, 70, 520, 42, window, nullptr, nullptr, nullptr);
    CreateWindowW(L"STATIC", localized(L"Your mailbox stays on this PC. No domain setup is needed.", L"Dein Postfach bleibt auf diesem PC. Du brauchst keine eigene Domain."), WS_CHILD | WS_VISIBLE, x, 122, 520, 40, window, nullptr, nullptr, nullptr);
    CreateWindowW(L"STATIC", localized(L"Mailbox name", L"Postfachname"), WS_CHILD | WS_VISIBLE, x, 184, 520, 22, window, nullptr, nullptr, nullptr);
    HWND mailboxName = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, x, 208, 366, 32, window, (HMENU)MailboxNameId, nullptr, nullptr);
    SendMessageW(mailboxName, EM_SETLIMITTEXT, 64, 0);
    CreateWindowW(L"STATIC", L"@vesper.test", WS_CHILD | WS_VISIBLE, x + 378, 214, 142, 24, window, nullptr, nullptr, nullptr);
    CreateWindowW(L"STATIC", localized(L"Password (at least 12 characters)", L"Passwort (mindestens 12 Zeichen)"), WS_CHILD | WS_VISIBLE, x, 264, 520, 22, window, nullptr, nullptr, nullptr);
    HWND password = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_PASSWORD, x, 288, 520, 32, window, (HMENU)PasswordId, nullptr, nullptr);
    SendMessageW(password, EM_SETLIMITTEXT, 128, 0);
    CreateWindowW(L"STATIC", message, WS_CHILD | WS_VISIBLE, x, 344, 520, 36, window, (HMENU)105, nullptr, nullptr);
    CreateWindowW(L"BUTTON", localized(L"Get started", L"Los geht's"), WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, x + 370, 398, 150, 36, window, (HMENU)CreateId, nullptr, nullptr);
    EnumChildWindows(window, [](HWND child, LPARAM) -> BOOL {
        SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        return TRUE;
    }, 0);
}

static void startWebView(AppState *state) {
    auto callback = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
        [state](HRESULT result, ICoreWebView2Environment *environment) -> HRESULT {
            if (FAILED(result) || !environment) {
                MessageBoxW(state->window, localized(L"Microsoft Edge WebView2 is unavailable. Install the WebView2 Runtime and reopen Vesper Mail.", L"Microsoft Edge WebView2 ist nicht verfügbar. Installiere die WebView2 Runtime und starte Vesper Mail erneut."), L"Vesper Mail", MB_ICONERROR);
                return result;
            }
            return environment->CreateCoreWebView2Controller(state->window,
                Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                    [state](HRESULT controllerResult, ICoreWebView2Controller *controller) -> HRESULT {
                        if (FAILED(controllerResult) || !controller) return controllerResult;
                        state->controller = controller;
                        state->controller->get_CoreWebView2(&state->webview);
                        RECT bounds{};
                        GetClientRect(state->window, &bounds);
                        state->controller->put_Bounds(bounds);
                        state->webview->Navigate(L"http://127.0.0.1:8080");
                        return S_OK;
                    }).Get());
        });
    HRESULT result = CreateCoreWebView2EnvironmentWithOptions(nullptr, state->webviewDirectory.c_str(), nullptr, callback.Get());
    if (FAILED(result)) MessageBoxW(state->window, localized(L"Microsoft Edge WebView2 is unavailable. Install the WebView2 Runtime and reopen Vesper Mail.", L"Microsoft Edge WebView2 ist nicht verfügbar. Installiere die WebView2 Runtime und starte Vesper Mail erneut."), L"Vesper Mail", MB_ICONERROR);
}

static void showMail(AppState *state) {
    if (!state->service) {
        const std::string data = toUtf8(state->dataDirectory);
        state->service = vesper_service_start(data.c_str());
    }
    if (!state->service) {
        MessageBoxW(state->window, localized(L"The local service could not start. Check its private data folder and ports 8080 and 17443.", L"Der lokale Dienst konnte nicht starten. Prüfe den privaten Speicher sowie die Ports 8080 und 17443."), L"Vesper Mail", MB_ICONERROR);
        return;
    }
    EnumChildWindows(state->window, [](HWND child, LPARAM) -> BOOL { DestroyWindow(child); return TRUE; }, 0);
    startWebView(state);
}

static LRESULT CALLBACK windowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    auto *state = reinterpret_cast<AppState *>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto *create = reinterpret_cast<CREATESTRUCTW *>(lParam);
        state = static_cast<AppState *>(create->lpCreateParams);
        state->window = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return DefWindowProcW(window, message, wParam, lParam);
    switch (message) {
    case WM_CREATE: {
        wchar_t *local = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &local))) {
            state->dataDirectory = std::wstring(local) + L"\\Vesper Mail";
            state->webviewDirectory = state->dataDirectory + L"\\WebView";
            CoTaskMemFree(local);
        }
        SHCreateDirectoryExW(nullptr, state->dataDirectory.c_str(), nullptr);
        if (GetFileAttributesW((state->dataDirectory + L"\\server.conf").c_str()) != INVALID_FILE_ATTRIBUTES) showMail(state);
        else showSetup(window);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wParam) == CreateId) {
            const std::string path = toUtf8(state->dataDirectory);
            const std::string mailboxName = toUtf8(readControl(window, MailboxNameId));
            std::string password = toUtf8(readControl(window, PasswordId));
            if (password.size() < 12 || password.size() > 128) {
                SetWindowTextW(GetDlgItem(window, 105), localized(L"Choose a mailbox name and a password with at least 12 characters.", L"Wähle einen Postfachnamen und ein Passwort mit mindestens 12 Zeichen."));
                SecureZeroMemory(password.data(), password.size());
                return 0;
            }
            int result = vesper_setup_local(path.c_str(), mailboxName.c_str(), password.c_str());
            SecureZeroMemory(password.data(), password.size());
            SetWindowTextW(GetDlgItem(window, PasswordId), L"");
            if (result == 0) showMail(state);
            else SetWindowTextW(GetDlgItem(window, 105), localized(L"Mailbox setup failed. Please try again.", L"Das Postfach konnte nicht erstellt werden. Bitte versuche es erneut."));
            return 0;
        }
        break;
    case WM_SIZE:
        if (state->controller) { RECT bounds{}; GetClientRect(window, &bounds); state->controller->put_Bounds(bounds); }
        return 0;
    case WM_DESTROY:
        if (state->service) { vesper_service_stop(state->service); state->service = nullptr; }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    AppState state;
    WNDCLASSW cls{};
    cls.lpfnWndProc = windowProc;
    cls.hInstance = instance;
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.hIcon = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(VesperIconId), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE));
    cls.hIconSm = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(VesperIconId), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    cls.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    cls.lpszClassName = L"VesperMailWindow";
    RegisterClassW(&cls);
    HWND window = CreateWindowExW(0, cls.lpszClassName, L"Vesper Mail", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 980, 720, nullptr, nullptr, instance, &state);
    if (!window) return 1;
    ShowWindow(window, show);
    UpdateWindow(window);
    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) { TranslateMessage(&message); DispatchMessageW(&message); }
    CoUninitialize();
    return (int)message.wParam;
}
