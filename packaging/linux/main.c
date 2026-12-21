#include <gtk/gtk.h>
#include <webkit/webkit.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern int32_t vesper_setup_local(const char *, const char *, const char *);
extern void *vesper_service_start(const char *);
extern void vesper_service_stop(void *);

typedef struct {
    GtkApplication *application;
    GtkWindow *window;
    GtkWidget *mailbox_name;
    GtkWidget *password;
    GtkWidget *message;
    char data_dir[4096];
    void *service;
} MailApp;

static gboolean close_window(GtkWindow *window, gpointer context);

static const char *localized(const char *english, const char *german) {
    const gchar * const *names = g_get_language_names();
    for (size_t i = 0; names[i] != NULL; ++i) {
        if (g_ascii_strncasecmp(names[i], "de", 2) == 0) return german;
    }
    return english;
}

static void set_message(MailApp *app, const char *message) {
    gtk_label_set_text(GTK_LABEL(app->message), message);
}

static void wipe_secret(char *secret, size_t length) {
    volatile char *bytes = secret;
    while (length--) *bytes++ = 0;
}

static void show_mail(MailApp *app) {
    if (!app->service) app->service = vesper_service_start(app->data_dir);
    if (!app->service) {
        set_message(app, localized("The local service could not start. Check its private data folder and ports.", "Der lokale Dienst konnte nicht starten. Prüfe den privaten Speicher und die Ports."));
        return;
    }
    GtkWidget *view = webkit_web_view_new();
    webkit_web_view_load_uri(WEBKIT_WEB_VIEW(view), "http://127.0.0.1:8080");
    gtk_window_set_child(app->window, view);
}

static void create_mailbox(GtkButton *button, gpointer context) {
    (void)button;
    MailApp *app = context;
    const char *mailbox_name = gtk_editable_get_text(GTK_EDITABLE(app->mailbox_name));
    const char *field_password = gtk_editable_get_text(GTK_EDITABLE(app->password));
    size_t password_len = strlen(field_password);
    if (password_len < 12 || password_len > 128 || !*mailbox_name) {
        set_message(app, localized("Choose a mailbox name and a password of at least 12 characters.", "Wähle einen Postfachnamen und ein Passwort mit mindestens 12 Zeichen."));
        return;
    }
    char *password = g_strdup(field_password);
    int result = vesper_setup_local(app->data_dir, mailbox_name, password);
    wipe_secret(password, password_len);
    g_free(password);
    gtk_editable_set_text(GTK_EDITABLE(app->password), "");
    if (result != 0) {
        set_message(app, localized("Mailbox setup failed. Please try again.", "Das Postfach konnte nicht erstellt werden. Bitte versuche es erneut."));
        return;
    }
    show_mail(app);
}

static GtkWidget *entry(const char *placeholder, gboolean secret) {
    GtkWidget *field = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(field), placeholder);
    gtk_entry_set_visibility(GTK_ENTRY(field), !secret);
    gtk_entry_set_max_length(GTK_ENTRY(field), secret ? 128 : 64);
    return field;
}

static void show_setup(MailApp *app) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(box, 28);
    gtk_widget_set_margin_bottom(box, 28);
    gtk_widget_set_margin_start(box, 32);
    gtk_widget_set_margin_end(box, 32);
    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title), "<span size='xx-large' weight='semibold'>Vesper Mail</span>");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0f);
    gtk_box_append(GTK_BOX(box), title);
    GtkWidget *description = gtk_label_new(localized("Your mailbox stays on this computer. No domain setup is needed.", "Dein Postfach bleibt auf diesem Computer. Du brauchst keine eigene Domain."));
    gtk_label_set_wrap(GTK_LABEL(description), TRUE);
    gtk_label_set_xalign(GTK_LABEL(description), 0.0f);
    gtk_box_append(GTK_BOX(box), description);
    GtkWidget *identity_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    app->mailbox_name = entry(localized("Mailbox name", "Postfachname"), FALSE);
    gtk_widget_set_hexpand(app->mailbox_name, TRUE);
    GtkWidget *suffix = gtk_label_new("@vesper.test");
    gtk_box_append(GTK_BOX(identity_row), app->mailbox_name);
    gtk_box_append(GTK_BOX(identity_row), suffix);
    app->password = entry(localized("Password (at least 12 characters)", "Passwort (mindestens 12 Zeichen)"), TRUE);
    gtk_box_append(GTK_BOX(box), identity_row);
    gtk_box_append(GTK_BOX(box), app->password);
    app->message = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(app->message), TRUE);
    gtk_label_set_xalign(GTK_LABEL(app->message), 0.0f);
    gtk_box_append(GTK_BOX(box), app->message);
    GtkWidget *button = gtk_button_new_with_label(localized("Get started", "Los geht's"));
    gtk_widget_set_halign(button, GTK_ALIGN_END);
    g_signal_connect(button, "clicked", G_CALLBACK(create_mailbox), app);
    gtk_box_append(GTK_BOX(box), button);
    gtk_window_set_child(app->window, box);
}

static void activate(GtkApplication *application, gpointer context) {
    MailApp *app = context;
    app->application = application;
    app->window = GTK_WINDOW(gtk_application_window_new(application));
    gtk_window_set_title(app->window, "Vesper Mail");
    gtk_window_set_default_size(app->window, 980, 720);
    char config_path[4096];
    snprintf(config_path, sizeof(config_path), "%s/server.conf", app->data_dir);
    if (g_file_test(config_path, G_FILE_TEST_IS_REGULAR)) show_mail(app);
    else show_setup(app);
    g_signal_connect(app->window, "close-request", G_CALLBACK(close_window), app);
    gtk_window_present(app->window);
}

static gboolean close_window(GtkWindow *window, gpointer context) {
    (void)window;
    MailApp *app = context;
    if (app->service) { vesper_service_stop(app->service); app->service = NULL; }
    return FALSE;
}

int main(int argc, char **argv) {
    MailApp app = {0};
    const char *base = g_get_user_data_dir();
    if (snprintf(app.data_dir, sizeof(app.data_dir), "%s/vesper-mail", base) >= (int)sizeof(app.data_dir)) return 2;
    if (g_mkdir_with_parents(app.data_dir, 0700) != 0) return 2;
    chmod(app.data_dir, 0700);
    app.application = gtk_application_new("io.vespermail.Desktop", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app.application, "activate", G_CALLBACK(activate), &app);
    int status = g_application_run(G_APPLICATION(app.application), argc, argv);
    g_object_unref(app.application);
    return status;
}
