const $ = selector => document.querySelector(selector);
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const NOTE_MAGIC = enc.encode('VSPNOTE1');
const MAX_NOTE_BYTES = 3 * 1024 * 1024;
const MAX_ATTACHMENTS = 10;
const worker = new Worker('/crypto-worker.js?v=10');
let workerSeq = 0;
const workerCalls = new Map();
let account = '';
let keys = null;
let vaultRecord = null;
let activeFolder = 'INBOX';
let activeUid = null;
let contacts = [];
let attachmentUrls = [];
let pendingContact = null;

const COPY = {
  en: {
    language: 'Language', mailboxAccess: 'Mailbox access', loginIntro: 'Use the address and password you chose when you created your mailbox.', mailAccount: 'Email address', accountPassword: 'Mailbox password', signIn: 'Open mailbox', createMailbox: 'Create mailbox', createMailboxIntro: 'Choose a name and a password. Vesper Mail will open the new mailbox automatically.', mailboxName: 'Mailbox name', yourAddress: 'Your address', newMailboxPassword: 'Create a password', repeatPassword: 'Enter the password again', passwordRules: 'At least 12 characters. Numbers are allowed; avoid obvious sequences. This password also protects your encryption keys.', forgotMailboxHelp: 'Forgot the password? It cannot be reset. Create a new mailbox with a different name; the old one will remain locked.', localAddressHelp: 'This address works only on this device. Public email services are not connected.', noPasswordReset: 'Save the password somewhere safe. There is no password reset.', mailboxExists: 'That address is already in use. Choose a different name.', invalidMailboxName: 'Choose a mailbox name using letters, numbers, dots, underscores, plus signs, or hyphens.', passwordMismatch: 'The two passwords do not match.', mailboxCreationFailed: 'The mailbox could not be created. Try again.',
    people: 'People', keysAndContacts: 'People', keysShort: 'People', signOut: 'Sign out', mailboxFolders: 'Mailbox folders', compose: 'Compose', inbox: 'Inbox', sent: 'Sent', localService: 'Local service', about: 'Guide', refresh: 'Refresh', messages: 'Messages', noMessages: 'No messages yet', emptyInbox: 'Messages for this account will appear here.', firstContactHelp: 'Your encryption keys are ready. Follow the steps below to add someone and send a message.', firstStepsTitle: 'Your first message', stepShareContact: 'In People, choose Share my contact and send the downloaded file to the person.', stepAddContact: 'Ask them to send their contact file. Choose Add someone and select that file.', stepCheckCode: 'Compare the safety code in person or by phone. If it matches, tick the box and choose Add contact.', stepWriteMessage: 'Choose Compose, select the contact, write the subject and message, then choose Send. It is encrypted automatically.', addSomeone: 'Add someone', messageContent: 'Message content', openAMessage: 'Open a message', readerHint: 'Choose a message from the list, or compose a new one.', encryptedBeforeDelivery: 'Messages are encrypted before they reach the local service.', remove: 'Remove',
    newMessage: 'New message', composeSteps: 'Choose a contact, write a subject and message, then choose Send. The message is encrypted automatically.', to: 'To', chooseContact: 'Choose a contact', subject: 'Subject', message: 'Message', writeMessage: 'Write your message', attachments: 'Attachments', attachmentLimit: '(up to 10 files, 3 MiB total)', endToEndEncrypted: 'End-to-end encrypted', send: 'Send', close: 'Close',
    createKeys: 'Create your keys', createKeysHelp: 'Your keys are created automatically and saved in this browser.', mailAddress: 'Email address', vaultPassphrase: 'Password', passphraseLimit: '', generateKeys: 'Continue', unlockVault: 'Open your saved keys', unlock: 'Continue', keysUnlocked: 'Encryption is ready', contactExchangeHelp: 'Follow these steps to add someone:', legacyContactsRequireReimport: 'Add these contacts again and check their safety codes to keep conversations protected.', exportContact: 'Share my contact', importContact: 'Add someone', confirmContact: 'Check the safety code', contactFileFor: 'Contact file for', fingerprintHelp: 'Compare the safety code with the person using another way to reach them, like a phone call.', typeFingerprint: 'I checked that the code matches.', saveContact: 'Add contact', cancel: 'Cancel',
    guideTitle: 'Step-by-step guide', guideIntro: 'Here is the path from a new mailbox to your first message.', accountStepsTitle: 'Create and open your mailbox', accountStepOne: 'Choose a name. Vesper Mail creates an address such as name@vesper.test for this local installation.', accountStepTwo: 'Choose at least 12 characters. Numbers are allowed. This same password opens the mailbox and protects your encryption keys.', accountStepThree: 'Open the mailbox with the address and password you chose. Encryption starts automatically.', contactStepsTitle: 'Add someone', sendStepsTitle: 'Send a message', guideLocalLimit: 'This version only delivers to Vesper mailboxes on this device. Public email and other mail services are not connected yet.', germanGuide: 'German guide', vaultCopy: 'Your private keys are saved in this browser and protected by your mailbox password.', projectDocumentation: 'Project documentation', architecture: 'Architecture', encryption: 'Encryption', securityReview: 'Security review', localSetup: 'Local setup',
    finishEncryption: 'Turn on encryption', finishEncryptionHelp: 'Enter the same password you use to open your mailbox.', continue: 'Continue', savedKeysPassword: 'Password for saved keys', savedKeysHelp: 'Enter the password used to save these keys. New setups use your mailbox password.', encryptionReady: 'Encryption is ready', shareYourContact: 'Share my contact', checkSafetyCode: 'Check the safety code', safetyCodeHelp: 'Compare this code with the person using another way to reach them, like a phone call. Add them only if it matches.', fullFingerprint: 'Full fingerprint', safetyCodeLabel: 'Safety code', safetyCodeConfirmed: 'I checked that the code matches.', addContact: 'Add contact', settingUpEncryption: 'Setting up encryption…', retryEncryption: 'Encryption could not be set up. Enter your mailbox password to try again.', shortPassword: 'Use your mailbox password (at least 12 characters).',
    openingMailbox: 'Opening mailbox…', invalidCredentials: 'The email address or password is incorrect.', loginThrottled: 'Too many sign-in attempts. Wait one minute and try again.', loginTooLarge: 'Sign-in request is too large.', localIdentityMismatch: 'The key address must match the signed-in mail account.', passphraseTooShort: 'Use a key passphrase with at least 16 UTF-8 bytes.', generatingKeys: 'Setting up encryption…', vaultCreated: 'Encryption is ready.', noVault: 'No saved keys were found.', unlockingVault: 'Opening saved keys…', vaultUnlocked: 'Encryption is ready.', wrongPassphrase: 'That password did not open the saved keys.', differentMailbox: 'These keys belong to a different mail account.', contactExported: 'Contact file saved. Send it to the person and ask them to share theirs with you.', contactFileTooLarge: 'Contact file exceeds 5 KB.', invalidContact: 'This contact file could not be opened.', contactFingerprintMismatch: 'The safety code does not match. Check it with the person and try again.', contactSaved: 'Contact added: {identity}.', contactRemoved: 'Contact removed.',
    attachmentsHeading: 'Attachments', fileLimitError: 'Choose no more than 10 files and keep the total under 3 MiB.', filesSelected: '{count} file · {size} of 3 MiB', filesSelectedPlural: '{count} files · {size} of 3 MiB',
    recipientContactNeeded: 'Add the person from Contacts before writing to them.', unlockBeforeSend: 'Finish setting up encryption before writing a message.', contactOrVaultMissing: 'Add a contact and make sure encryption is ready first.', sealingMessage: 'Encrypting your message…', sendFailed: 'Message could not be sent. Check the local service and try again.',
    toPrefix: 'To: {address}', noSubject: '(no subject)', encryptedMessage: 'Encrypted message', signedVeil: 'Encrypted message', sealed: 'Encrypted', back: 'Back', delete: 'Delete', from: 'From {address}', recipient: 'To {address}', checkingSignature: 'Checking sender…', senderUntrusted: 'Message from {identity} · code {fingerprint}', senderUntrustedHelp: 'Add this person and check the safety code before opening the message.', trustedSender: 'Saved contact · {fingerprint}', unlockToRead: 'Open Contacts to unlock your saved keys.', verifiedSender: 'Encrypted message from a saved contact', messageOpenFailed: 'This message could not be checked or opened.', messageNotFound: 'Message not found.', requestFailed: 'Request failed ({status}).', unknownApiError: 'The local service could not complete this request.',
    browserWasmFailed: 'Could not load the Rust WebAssembly module.', invalidAbi: 'This cryptography module is not supported.', memoryLimit: 'The cryptography input exceeds the memory limit.', invalidVeil: 'The signature or encrypted message is invalid.', contactTrustPrompt: 'Check the fingerprint with the person before saving this contact.', chooseMaxAttachments: 'Choose no more than 10 attachments.', subjectBodyTooLarge: 'The subject or message is too large.', attachmentMetaTooLong: 'The attachment name or media type is too long.', noteTooLarge: 'Message and attachments exceed the 3 MiB limit.', noteHeaderTruncated: 'The encrypted message header is incomplete.', noteFormatLimit: 'The encrypted message exceeds its format limits.', noteTruncated: 'The encrypted message is incomplete.', attachmentHeaderTruncated: 'An attachment header is incomplete.', attachmentFormatLimit: 'An attachment exceeds its format limits.', trailingMessageData: 'The encrypted message contains unexpected data.', statusMessage: '{message}'
  },
  de: {
    language: 'Sprache', mailboxAccess: 'Postfachzugang', loginIntro: 'Nutze die Adresse und das Passwort, die du beim Anlegen deines Postfachs gewählt hast.', mailAccount: 'E-Mail-Adresse', accountPassword: 'Postfachpasswort', signIn: 'Postfach öffnen', createMailbox: 'Postfach erstellen', createMailboxIntro: 'Wähle einen Namen und ein Passwort. Vesper Mail öffnet das neue Postfach danach automatisch.', mailboxName: 'Postfachname', yourAddress: 'Deine Adresse', newMailboxPassword: 'Passwort festlegen', repeatPassword: 'Passwort erneut eingeben', passwordRules: 'Mindestens 12 Zeichen. Zahlen sind erlaubt, vermeide aber leicht erratbare Folgen. Dieses Passwort schützt auch deine Verschlüsselungsschlüssel.', forgotMailboxHelp: 'Passwort vergessen? Es lässt sich nicht zurücksetzen. Lege ein neues Postfach mit anderem Namen an; das alte bleibt gesperrt.', localAddressHelp: 'Diese Adresse funktioniert nur auf diesem Gerät. Öffentliche Maildienste sind nicht angebunden.', noPasswordReset: 'Bewahre das Passwort sicher auf. Es gibt keine Passwort-Zurücksetzung.', mailboxExists: 'Diese Adresse wird bereits verwendet. Wähle einen anderen Namen.', invalidMailboxName: 'Nutze für den Postfachnamen Buchstaben, Zahlen, Punkte, Unterstriche, Pluszeichen oder Bindestriche.', passwordMismatch: 'Die beiden Passwörter stimmen nicht überein.', mailboxCreationFailed: 'Das Postfach konnte nicht erstellt werden. Versuch es erneut.',
    people: 'Kontakte', keysAndContacts: 'Kontakte', keysShort: 'Kontakte', signOut: 'Abmelden', mailboxFolders: 'Postfachordner', compose: 'Verfassen', inbox: 'Posteingang', sent: 'Gesendet', localService: 'Lokaler Dienst', about: 'Anleitung', refresh: 'Aktualisieren', messages: 'Nachrichten', noMessages: 'Noch keine Nachrichten', emptyInbox: 'Nachrichten für dieses Konto erscheinen hier.', firstContactHelp: 'Deine Verschlüsselung ist bereit. Folge den Schritten unten, um jemanden hinzuzufügen und eine Nachricht zu senden.', firstStepsTitle: 'Deine erste Nachricht', stepShareContact: 'Öffne Kontakte, wähle Meinen Kontakt teilen und sende die heruntergeladene Datei an die Person.', stepAddContact: 'Bitte sie um ihre Kontaktdatei. Wähle Person hinzufügen und dann diese Datei aus.', stepCheckCode: 'Vergleicht den Sicherheitscode telefonisch oder persönlich. Wenn er stimmt, setze das Häkchen und wähle Kontakt hinzufügen.', stepWriteMessage: 'Wähle Verfassen, suche den Kontakt aus, schreibe Betreff und Nachricht und tippe auf Senden. Die Nachricht wird automatisch verschlüsselt.', addSomeone: 'Person hinzufügen', messageContent: 'Nachrichteninhalt', openAMessage: 'Nachricht öffnen', readerHint: 'Wähle eine Nachricht aus oder verfasse eine neue.', encryptedBeforeDelivery: 'Nachrichten werden verschlüsselt, bevor sie den lokalen Dienst erreichen.', remove: 'Entfernen',
    newMessage: 'Neue Nachricht', composeSteps: 'Wähle einen Kontakt, schreibe Betreff und Nachricht und tippe auf Senden. Die Nachricht wird automatisch verschlüsselt.', to: 'An', chooseContact: 'Kontakt auswählen', subject: 'Betreff', message: 'Nachricht', writeMessage: 'Nachricht schreiben', attachments: 'Anhänge', attachmentLimit: '(bis zu 10 Dateien, insgesamt 3 MiB)', endToEndEncrypted: 'Ende-zu-Ende verschlüsselt', send: 'Senden', close: 'Schließen',
    createKeys: 'Schlüssel erstellen', createKeysHelp: 'Deine Schlüssel werden automatisch erstellt und in diesem Browser gespeichert.', mailAddress: 'E-Mail-Adresse', vaultPassphrase: 'Passwort', passphraseLimit: '', generateKeys: 'Weiter', unlockVault: 'Gespeicherte Schlüssel öffnen', unlock: 'Weiter', keysUnlocked: 'Verschlüsselung ist bereit', contactExchangeHelp: 'Folge diesen Schritten, um jemanden hinzuzufügen:', legacyContactsRequireReimport: 'Füge diese Kontakte erneut hinzu und prüfe ihre Sicherheitscodes, damit Gespräche geschützt bleiben.', exportContact: 'Meinen Kontakt teilen', importContact: 'Person hinzufügen', confirmContact: 'Sicherheitscode prüfen', contactFileFor: 'Kontaktdatei für', fingerprintHelp: 'Vergleiche den Sicherheitscode mit der Person über einen anderen Weg, zum Beispiel telefonisch.', typeFingerprint: 'Ich habe geprüft, dass der Code übereinstimmt.', saveContact: 'Kontakt hinzufügen', cancel: 'Abbrechen',
    guideTitle: 'Schritt-für-Schritt-Anleitung', guideIntro: 'So kommst du vom neuen Postfach zur ersten Nachricht.', accountStepsTitle: 'Postfach anlegen und öffnen', accountStepOne: 'Wähle einen Namen. Vesper Mail erstellt dafür eine Adresse wie name@vesper.test, die nur in dieser lokalen Installation funktioniert.', accountStepTwo: 'Wähle mindestens 12 Zeichen. Zahlen sind erlaubt. Dasselbe Passwort öffnet dein Postfach und schützt deine Verschlüsselungsschlüssel.', accountStepThree: 'Öffne dein Postfach mit der gewählten Adresse und demselben Passwort. Die Verschlüsselung startet automatisch.', contactStepsTitle: 'Person hinzufügen', sendStepsTitle: 'Nachricht senden', guideLocalLimit: 'Diese Version stellt nur an Vesper-Postfächer auf diesem Gerät zu. Öffentliche E-Mail-Adressen und andere Maildienste sind noch nicht angebunden.', germanGuide: 'Anleitung auf Deutsch', vaultCopy: 'Deine privaten Schlüssel liegen in diesem Browser und sind mit deinem Postfachpasswort geschützt.', projectDocumentation: 'Projektdokumentation', architecture: 'Architektur', encryption: 'Verschlüsselung', securityReview: 'Sicherheitsprüfung', localSetup: 'Lokaler Betrieb',
    finishEncryption: 'Verschlüsselung einschalten', finishEncryptionHelp: 'Gib dasselbe Passwort ein, mit dem du dein Postfach öffnest.', continue: 'Weiter', savedKeysPassword: 'Passwort für gespeicherte Schlüssel', savedKeysHelp: 'Gib das Passwort ein, mit dem du diese Schlüssel gespeichert hast. Bei neuen Einrichtungen gilt dein Postfachpasswort.', encryptionReady: 'Verschlüsselung ist bereit', shareYourContact: 'Meinen Kontakt teilen', checkSafetyCode: 'Sicherheitscode prüfen', safetyCodeHelp: 'Vergleiche diesen Code mit der Person über einen anderen Weg, zum Beispiel telefonisch. Füge sie nur hinzu, wenn der Code übereinstimmt.', fullFingerprint: 'Vollständiger Fingerabdruck', safetyCodeLabel: 'Sicherheitscode', safetyCodeConfirmed: 'Ich habe geprüft, dass der Code übereinstimmt.', addContact: 'Kontakt hinzufügen', settingUpEncryption: 'Verschlüsselung wird eingerichtet…', retryEncryption: 'Die Verschlüsselung konnte nicht eingerichtet werden. Gib dein Postfachpasswort ein und versuche es erneut.', shortPassword: 'Verwende dein Postfachpasswort mit mindestens 12 Zeichen.',
    openingMailbox: 'Postfach wird geöffnet…', invalidCredentials: 'E-Mail-Adresse oder Passwort ist falsch.', loginThrottled: 'Zu viele Anmeldeversuche. Warte eine Minute und versuche es erneut.', loginTooLarge: 'Die Anmeldeanfrage ist zu groß.', localIdentityMismatch: 'Die Schlüsseladresse muss mit dem angemeldeten Mailkonto übereinstimmen.', passphraseTooShort: 'Das Schlüsselpasswort muss mindestens 16 UTF-8-Byte enthalten.', generatingKeys: 'Verschlüsselung wird eingerichtet…', vaultCreated: 'Verschlüsselung ist bereit.', noVault: 'Keine gespeicherten Schlüssel gefunden.', unlockingVault: 'Gespeicherte Schlüssel werden geöffnet…', vaultUnlocked: 'Verschlüsselung ist bereit.', wrongPassphrase: 'Mit diesem Passwort konnten die gespeicherten Schlüssel nicht geöffnet werden.', differentMailbox: 'Diese Schlüssel gehören zu einem anderen Mailkonto.', contactExported: 'Kontaktdatei gespeichert. Sende sie der Person und bitte sie, dir ihre Datei zu schicken.', contactFileTooLarge: 'Die Kontaktdatei ist größer als 5 KB.', invalidContact: 'Diese Kontaktdatei konnte nicht geöffnet werden.', contactFingerprintMismatch: 'Der Sicherheitscode stimmt nicht überein. Prüfe ihn mit der Person und versuche es erneut.', contactSaved: 'Kontakt hinzugefügt: {identity}.', contactRemoved: 'Kontakt entfernt.',
    attachmentsHeading: 'Anhänge', fileLimitError: 'Wähle höchstens 10 Dateien mit insgesamt maximal 3 MiB aus.', filesSelected: '{count} Datei · {size} von 3 MiB', filesSelectedPlural: '{count} Dateien · {size} von 3 MiB',
    recipientContactNeeded: 'Füge die Person unter Kontakte hinzu, bevor du ihr schreibst.', unlockBeforeSend: 'Richte zuerst die Verschlüsselung ein.', contactOrVaultMissing: 'Füge zuerst einen Kontakt hinzu und richte die Verschlüsselung ein.', sealingMessage: 'Nachricht wird verschlüsselt…', sendFailed: 'Nachricht konnte nicht gesendet werden. Prüfe den lokalen Dienst und versuche es erneut.',
    toPrefix: 'An: {address}', noSubject: '(ohne Betreff)', encryptedMessage: 'Verschlüsselte Nachricht', signedVeil: 'Verschlüsselte Nachricht', sealed: 'Verschlüsselt', back: 'Zurück', delete: 'Löschen', from: 'Von {address}', recipient: 'An {address}', checkingSignature: 'Absender wird geprüft…', senderUntrusted: 'Nachricht von {identity} · Code {fingerprint}', senderUntrustedHelp: 'Füge die Person hinzu und prüfe den Sicherheitscode, bevor du die Nachricht öffnest.', trustedSender: 'Gespeicherter Kontakt · {fingerprint}', unlockToRead: 'Öffne Kontakte, um deine gespeicherten Schlüssel zu entsperren.', verifiedSender: 'Verschlüsselte Nachricht von einem gespeicherten Kontakt', messageOpenFailed: 'Diese Nachricht konnte nicht geprüft oder geöffnet werden.', messageNotFound: 'Nachricht nicht gefunden.', requestFailed: 'Anfrage fehlgeschlagen ({status}).', unknownApiError: 'Der lokale Dienst konnte die Anfrage nicht ausführen.',
    browserWasmFailed: 'Das Rust-WebAssembly-Modul konnte nicht geladen werden.', invalidAbi: 'Dieses Kryptografiemodul wird nicht unterstützt.', memoryLimit: 'Die Kryptografie-Eingabe überschreitet den Speichergrenzwert.', invalidVeil: 'Die Signatur oder verschlüsselte Nachricht ist ungültig.', contactTrustPrompt: 'Vergleiche den Fingerabdruck mit der Person, bevor du den Kontakt speicherst.', chooseMaxAttachments: 'Wähle höchstens 10 Anhänge aus.', subjectBodyTooLarge: 'Betreff oder Nachricht sind zu groß.', attachmentMetaTooLong: 'Der Dateiname oder Medientyp des Anhangs ist zu lang.', noteTooLarge: 'Nachricht und Anhänge überschreiten zusammen 3 MiB.', noteHeaderTruncated: 'Der Kopf der verschlüsselten Nachricht ist unvollständig.', noteFormatLimit: 'Die verschlüsselte Nachricht überschreitet das Formatlimit.', noteTruncated: 'Die verschlüsselte Nachricht ist unvollständig.', attachmentHeaderTruncated: 'Der Kopf eines Anhangs ist unvollständig.', attachmentFormatLimit: 'Ein Anhang überschreitet das Formatlimit.', trailingMessageData: 'Die verschlüsselte Nachricht enthält unerwartete Daten.', statusMessage: '{message}'
  }
};
function savedLanguage() {
  try { const saved = localStorage.getItem('vesper-language'); if (saved === 'en' || saved === 'de') return saved; } catch { }
  return navigator.language?.toLowerCase().startsWith('de') ? 'de' : 'en';
}
let language = savedLanguage();
function t(key, values = {}) {
  let value = COPY[language][key] || COPY.en[key] || key;
  for (const [name, replacement] of Object.entries(values)) value = value.replaceAll(`{${name}}`, String(replacement));
  return value;
}
function translatePage() {
  document.documentElement.lang = language;
  document.querySelectorAll('[data-i18n]').forEach(element => { element.textContent = t(element.dataset.i18n); });
  document.querySelectorAll('[data-i18n-placeholder]').forEach(element => { element.placeholder = t(element.dataset.i18nPlaceholder); });
  document.querySelectorAll('[data-i18n-aria-label]').forEach(element => { element.setAttribute('aria-label', t(element.dataset.i18nAriaLabel)); });
  document.querySelectorAll('.language-select').forEach(select => { select.value = language; select.setAttribute('aria-label', t('language')); });
}
function localizeError(message) {
  const known = {
    'invalid credentials': 'invalidCredentials',
    'Sign-in failed.': 'invalidCredentials',
    'Mailbox already exists. Choose a different name.': 'mailboxExists',
    'Choose a valid mailbox name.': 'invalidMailboxName',
    'Use a password with at least 12 and no more than 128 bytes.': 'passwordRules',
    'Could not create the mailbox.': 'mailboxCreationFailed',
    'too many failed sign-in attempts; wait one minute': 'loginThrottled',
    'Sign-in request too large': 'loginTooLarge',
    'No local vault found.': 'noVault',
    'This key vault belongs to a different mailbox.': 'differentMailbox',
    'Send failed. Vesper Mail currently delivers only to local accounts.': 'sendFailed',
    'Invalid contact bundle.': 'invalidContact',
    'Could not load the Rust WebAssembly module.': 'browserWasmFailed',
    'Unsupported cryptography ABI.': 'invalidAbi',
    'Cryptography input exceeds the memory limit.': 'memoryLimit',
    'Invalid signature or Vesper Veil message.': 'invalidVeil',
    [`Choose no more than ${MAX_ATTACHMENTS} attachments.`]: 'chooseMaxAttachments',
    'Subject or message body is too large.': 'subjectBodyTooLarge',
    'Attachment name or media type is too long.': 'attachmentMetaTooLong',
    'Message and attachments exceed the 3 MiB limit.': 'noteTooLarge',
    'Encrypted message has a truncated header.': 'noteHeaderTruncated',
    'Encrypted message exceeds its format limits.': 'noteFormatLimit',
    'Encrypted message is truncated.': 'noteTruncated',
    'Attachment header is truncated.': 'attachmentHeaderTruncated',
    'Attachment exceeds its format limits.': 'attachmentFormatLimit',
    'Encrypted message has trailing data.': 'trailingMessageData'
  };
  if (known[message]) return t(known[message]);
  if (message === 'Wrong passphrase or damaged vault file.') return t('wrongPassphrase');
  if (message === 'The local key identity must match the signed-in account exactly.') return t('localIdentityMismatch');
  if (message.startsWith('Request failed (')) return t('requestFailed', { status: message.match(/\d+/)?.[0] || '?' });
  if (message === 'Message not found.') return t('messageNotFound');
  return message || t('unknownApiError');
}
translatePage();
document.querySelectorAll('.language-select').forEach(select => select.addEventListener('change', async event => {
  language = event.currentTarget.value === 'de' ? 'de' : 'en';
  try { localStorage.setItem('vesper-language', language); } catch { }
  translatePage();
  $('#login-status').textContent = ''; $('#compose-status').textContent = ''; $('#vault-status').textContent = '';
  if (account) {
    renderContacts();
    await refreshMessages().catch(error => status($('#login-status'), error.message));
    if (activeUid) {
      const row = [...document.querySelectorAll('.message-row')].find(item => item.dataset.uid === String(activeUid));
      await openMessage(activeUid, row);
    }
  }
}));

worker.onmessage = event => {
  const pending = workerCalls.get(event.data.id);
  if (!pending) return;
  workerCalls.delete(event.data.id);
  event.data.error ? pending.reject(new Error(event.data.error)) : pending.resolve(event.data.result);
};
function cryptoCall(kind, data) {
  return new Promise((resolve, reject) => {
    const id = ++workerSeq;
    workerCalls.set(id, { resolve, reject });
    worker.postMessage({ id, kind, data });
  });
}
function db() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('vesper-browser-v1', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('records', { keyPath: 'id' });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function getRecord(id) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const r = d.transaction('records').objectStore('records').get(id);
    r.onsuccess = () => resolve(r.result || null); r.onerror = () => reject(r.error);
  });
}
function vaultId(owner = account) { return `vault:${owner.toLowerCase()}`; }
function safetyCode(fingerprint) { return fingerprint.slice(0, 32).match(/.{4}/g)?.join(' ') || fingerprint; }
async function putRecord(record) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('records', 'readwrite'); tx.objectStore('records').put(record);
    tx.oncomplete = resolve; tx.onerror = () => reject(tx.error);
  });
}
async function removeRecord(id) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('records', 'readwrite'); tx.objectStore('records').delete(id);
    tx.oncomplete = resolve; tx.onerror = () => reject(tx.error);
  });
}
function encode64(bytes) {
  let binary = ''; const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  return btoa(binary);
}
function decode64(value) {
  const binary = atob(value.replace(/\s/g, ''));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function encodeNote(subject, body, files) {
  if (files.length > MAX_ATTACHMENTS) throw new Error(t('chooseMaxAttachments'));
  const subjectBytes = enc.encode(subject);
  const bodyBytes = enc.encode(body);
  let attachments = [];
  try {
    if (subjectBytes.length > 1024 || bodyBytes.length > 1024 * 1024) throw new Error(t('subjectBodyTooLarge'));
    attachments = files.map(file => {
      const name = file.name.replace(/[\\/\u0000-\u001f\u007f]/g, '_').slice(0, 255) || 'attachment';
      const type = file.type || 'application/octet-stream';
      const nameBytes = enc.encode(name);
      const typeBytes = enc.encode(type);
      if (nameBytes.length > 255 || typeBytes.length > 127) throw new Error(t('attachmentMetaTooLong'));
      return { file, nameBytes, typeBytes };
    });
    let total = 16 + subjectBytes.length + bodyBytes.length;
    for (const item of attachments) total += 8 + item.nameBytes.length + item.typeBytes.length + item.file.size;
    if (total > MAX_NOTE_BYTES) throw new Error(t('noteTooLarge'));
    const out = new Uint8Array(total); const view = new DataView(out.buffer);
    out.set(NOTE_MAGIC, 0); view.setUint16(8, subjectBytes.length, false); view.setUint32(10, bodyBytes.length, false); view.setUint16(14, attachments.length, false);
    let at = 16; out.set(subjectBytes, at); at += subjectBytes.length; out.set(bodyBytes, at); at += bodyBytes.length;
    for (const item of attachments) {
      view.setUint16(at, item.nameBytes.length, false); view.setUint16(at + 2, item.typeBytes.length, false); view.setUint32(at + 4, item.file.size, false); at += 8;
      out.set(item.nameBytes, at); at += item.nameBytes.length; out.set(item.typeBytes, at); at += item.typeBytes.length;
      item.offset = at; at += item.file.size;
    }
    return { out, attachments };
  } finally {
    subjectBytes.fill(0); bodyBytes.fill(0);
    for (const item of attachments) { item.nameBytes.fill(0); item.typeBytes.fill(0); }
  }
}
async function sealNote(subject, body, files) {
  const note = encodeNote(subject, body, files);
  try {
    for (const item of note.attachments) {
      const bytes = new Uint8Array(await item.file.arrayBuffer());
      note.out.set(bytes, item.offset);
      bytes.fill(0);
    }
    return note.out;
  } catch (error) { note.out.fill(0); throw error; }
}
function decodeNote(bytes) {
  if (bytes.length < NOTE_MAGIC.length || !NOTE_MAGIC.every((b, i) => bytes[i] === b)) return null;
  if (bytes.length < 16) throw new Error(t('noteHeaderTruncated'));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const subjectLength = view.getUint16(8, false); const bodyLength = view.getUint32(10, false); const count = view.getUint16(14, false);
  if (subjectLength > 1024 || bodyLength > 1024 * 1024 || count > MAX_ATTACHMENTS) throw new Error(t('noteFormatLimit'));
  let at = 16;
  const take = length => { if (length > bytes.length - at) throw new Error(t('noteTruncated')); const part = bytes.subarray(at, at + length); at += length; return part; };
  const subject = dec.decode(take(subjectLength)); const body = dec.decode(take(bodyLength)); const attachments = [];
  try {
    for (let i = 0; i < count; i++) {
      if (bytes.length - at < 8) throw new Error(t('attachmentHeaderTruncated'));
      const nameLength = view.getUint16(at, false); const typeLength = view.getUint16(at + 2, false); const dataLength = view.getUint32(at + 4, false); at += 8;
      if (nameLength > 255 || typeLength > 127 || dataLength > MAX_NOTE_BYTES) throw new Error(t('attachmentFormatLimit'));
      const name = dec.decode(take(nameLength)); const type = dec.decode(take(typeLength)); const content = take(dataLength).slice();
      attachments.push({ name, type, content });
    }
    if (at !== bytes.length) throw new Error(t('trailingMessageData'));
    return { subject, body, attachments };
  } catch (error) { attachments.forEach(item => item.content.fill(0)); throw error; }
}
function clearAttachmentUrls() { for (const url of attachmentUrls) URL.revokeObjectURL(url); attachmentUrls = []; }
function renderAttachments(container, attachments) {
  container.replaceChildren();
  if (!attachments.length) return;
  try {
    const heading = document.createElement('h2'); heading.textContent = t('attachmentsHeading'); container.append(heading);
    for (const item of attachments) {
      const link = document.createElement('a'); const blob = new Blob([item.content], { type: item.type || 'application/octet-stream' });
      link.href = URL.createObjectURL(blob); attachmentUrls.push(link.href); link.download = item.name; link.textContent = `${item.name} · ${formatBytes(item.content.length)}`;
      container.append(link);
    }
  } finally { attachments.forEach(item => item.content.fill(0)); }
}
function formatBytes(n) { return n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`; }
function encodeHex(bytes) { let out = ''; for (const byte of bytes) out += byte.toString(16).padStart(2, '0'); return out; }
function selectedFileBytes(files) { return [...files].reduce((sum, file) => sum + file.size, 0); }
async function api(path, options = {}) {
  const response = await fetch(path, { credentials: 'same-origin', ...options });
  const text = await response.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
  if (!response.ok) throw new Error(localizeError(data.error || `Request failed (${response.status}).`));
  return data;
}
function formBody(values) { return new URLSearchParams(values).toString(); }
function status(el, message, bad = true) { el.textContent = localizeError(message); el.classList.toggle('success', !bad); }

async function enterMailbox(user, password) {
  account = user.toLowerCase();
  $('#account-label').textContent = account;
  $('#login-view').classList.add('hidden'); $('#mail-view').classList.remove('hidden');
  $('#first-run-status').classList.remove('hidden'); status($('#first-run-status'), t('settingUpEncryption'), false);
  try {
    await refreshMessages(); await loadVaultState(password);
    $('#first-run-status').textContent = ''; $('#first-run-status').classList.add('hidden');
    try { localStorage.setItem('vesper-last-account', account); } catch { }
  } catch (error) {
    keys?.bytes.fill(0); keys = null; account = '';
    $('#mail-view').classList.add('hidden'); $('#login-view').classList.remove('hidden');
    document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
    $('#first-run-status').classList.add('hidden');
    throw error;
  }
}

$('#login-form').addEventListener('submit', async event => {
  event.preventDefault(); const el = $('#login-status'); const button = event.currentTarget.querySelector('button[type="submit"]');
  status(el, t('openingMailbox'), false); button.disabled = true;
  const form = new FormData(event.currentTarget); let pass = String(form.get('password'));
  try {
    const user = String(form.get('account')).trim().toLowerCase();
    await api('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: formBody({ account: user, password: pass }) });
    await enterMailbox(user, pass);
  } catch (error) { status(el, error.message); }
  finally { pass = ''; $('#server-password').value = ''; button.disabled = false; }
});

function setLoginMode(mode) {
  const create = mode === 'create';
  $('#open-mailbox-panel').classList.toggle('hidden', create);
  $('#create-mailbox-panel').classList.toggle('hidden', !create);
  $('#open-mailbox-tab').classList.toggle('active', !create);
  $('#create-mailbox-tab').classList.toggle('active', create);
  $('#open-mailbox-tab').setAttribute('aria-pressed', String(!create));
  $('#create-mailbox-tab').setAttribute('aria-pressed', String(create));
  $('#login-status').textContent = '';
  (create ? $('#new-mailbox-name') : $('#account')).focus();
}
$('#open-mailbox-tab').addEventListener('click', () => setLoginMode('open'));
$('#create-mailbox-tab').addEventListener('click', () => setLoginMode('create'));
$('#new-mailbox-name').addEventListener('input', event => {
  const name = event.currentTarget.value.trim().toLowerCase();
  $('#address-preview').textContent = `${name || 'your-name'}@vesper.test`;
});
$('#register-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const name = String(form.get('mailbox')).trim().toLowerCase();
  let pass = String(form.get('password'));
  const confirm = String(form.get('confirm-password'));
  const button = event.currentTarget.querySelector('button[type="submit"]');
  const el = $('#login-status');
  if (enc.encode(pass).length < 12 || enc.encode(pass).length > 128) return status(el, t('passwordRules'));
  if (pass !== confirm) return status(el, t('passwordMismatch'));
  const user = `${name}@vesper.test`;
  status(el, t('openingMailbox'), false); button.disabled = true;
  try {
    await api('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: formBody({ mailbox: name, password: pass }) });
    await enterMailbox(user, pass);
  } catch (error) { status(el, error.message); }
  finally {
    pass = '';
    $('#new-mailbox-password').value = '';
    $('#confirm-mailbox-password').value = '';
    button.disabled = false;
  }
});

try {
  const lastAccount = localStorage.getItem('vesper-last-account');
  fetch(`/api/local-account?preferred=${encodeURIComponent(lastAccount || '')}`, { credentials: 'same-origin' }).then(response => response.ok ? response.json() : null).then(data => {
    if (data?.account && !$('#account').value) $('#account').value = data.account;
  }).catch(() => {});
} catch { }

async function createFirstVault(password) {
  let keyBundle = null; let vault = null;
  try {
    keyBundle = await cryptoCall('keygen', { identity: account });
    vault = await cryptoCall('vault-create', { keys: keyBundle, password });
    await putRecord({ id: vaultId(account), identity: account, bytes: encode64(vault) });
    keys = { identity: account, bytes: keyBundle };
    keyBundle = null;
  } finally {
    keyBundle?.fill(0); vault?.fill(0);
  }
}

async function loadVaultState(mailboxPassword) {
  pendingContact = null;
  const scopedId = vaultId();
  vaultRecord = await getRecord(scopedId);
  if (!vaultRecord) {
    const legacy = await getRecord('vault');
    if (legacy?.identity?.toLowerCase() === account) {
      vaultRecord = { ...legacy, id: scopedId };
      await putRecord(vaultRecord);
      await removeRecord('vault');
    }
  }
  if (vaultRecord?.identity?.toLowerCase() !== account) vaultRecord = null;
  if (!vaultRecord) {
    try { await createFirstVault(mailboxPassword); }
    catch (error) {
      openSettings('create');
      status($('#vault-status'), t('retryEncryption'));
    }
  } else {
    let bytes = null;
    try {
      bytes = await cryptoCall('vault-open', { vault: decode64(vaultRecord.bytes), password: mailboxPassword });
      const identity = await cryptoCall('key-identity', { keys: bytes });
      if (identity.toLowerCase() !== account) throw new Error('This key vault belongs to a different mailbox.');
      keys = { identity, bytes }; bytes = null;
    } catch {
      openSettings('unlock');
      $('#vault-identity').textContent = vaultRecord.identity;
    } finally { bytes?.fill(0); }
  }
  await loadContacts();
}
function openSettings(mode) {
  $('#vault-create').classList.toggle('hidden', mode !== 'create');
  $('#vault-unlock').classList.toggle('hidden', mode !== 'unlock');
  $('#vault-ready').classList.toggle('hidden', mode !== 'ready');
  if (mode === 'unlock' && vaultRecord) $('#vault-identity').textContent = vaultRecord.identity;
  if (mode === 'ready' && keys) $('#identity-ready').textContent = keys.identity;
  if (!$('#vault-dialog').open) $('#vault-dialog').showModal();
}
$('#settings-button').addEventListener('click', () => openSettings(keys ? 'ready' : (vaultRecord ? 'unlock' : 'create')));
$('#create-vault-button').addEventListener('click', async () => {
  let password = $('#vault-password-create').value;
  const el = $('#vault-status');
  if (enc.encode(password).length < 12) return status(el, t('shortPassword'));
  const button = $('#create-vault-button'); button.disabled = true; status(el, t('generatingKeys'), false);
  try {
    await createFirstVault(password);
    $('#vault-password-create').value = '';
    renderContacts(); openSettings('ready'); status(el, t('encryptionReady'), false);
  } catch (error) { status(el, error.message); }
  finally { password = ''; $('#vault-password-create').value = ''; button.disabled = false; }
});
$('#unlock-vault-button').addEventListener('click', async () => {
  let password = $('#vault-password-unlock').value; const el = $('#vault-status');
  if (!vaultRecord) return status(el, t('noVault'));
  const button = $('#unlock-vault-button'); let bytes = null; button.disabled = true; status(el, t('unlockingVault'), false);
  try {
    bytes = await cryptoCall('vault-open', { vault: decode64(vaultRecord.bytes), password });
    const identity = await cryptoCall('key-identity', { keys: bytes });
    if (identity.toLowerCase() !== account) {
      throw new Error('This key vault belongs to a different mailbox.');
    }
    keys = { identity, bytes };
    bytes = null;
    $('#vault-password-unlock').value = ''; openSettings('ready'); status(el, t('encryptionReady'), false);
  } catch (error) { status(el, error.message === 'This key vault belongs to a different mailbox.' ? t('differentMailbox') : t('wrongPassphrase')); $('#vault-password-unlock').value = ''; }
  finally { bytes?.fill(0); password = ''; $('#vault-password-unlock').value = ''; button.disabled = false; }
});

$('#export-contact-button').addEventListener('click', async () => {
  try {
    const bundle = await cryptoCall('contact-export', { keys: keys.bytes });
    download(`${keys.identity.replace(/[^a-z0-9._-]/gi, '_')}.vcontact`, bundle, 'application/octet-stream');
    status($('#vault-status'), t('contactExported'), false);
  } catch (error) { status($('#vault-status'), error.message); }
});
$('#import-contact-button').addEventListener('click', () => $('#contact-file').click());
$('#contact-file').addEventListener('change', async event => {
  const file = event.target.files?.[0]; if (!file) return;
  try {
    if (file.size > 5000) throw new Error(t('contactFileTooLarge'));
    const bundle = new Uint8Array(await file.arrayBuffer());
    try {
      const savedBundle = encode64(bundle);
      const info = await cryptoCall('contact-inspect', { bundle });
      pendingContact = { ...info, safetyCode: safetyCode(info.fingerprint), bundle: savedBundle };
      $('#contact-pending-identity').textContent = info.identity;
      $('#contact-pending-code').textContent = pendingContact.safetyCode;
      $('#contact-pending-fingerprint').textContent = info.fingerprint;
      $('#safety-code-confirm').checked = false;
      $('#confirm-contact-button').disabled = true;
      $('#contact-confirm').classList.remove('hidden');
      $('#safety-code-confirm').focus();
      status($('#vault-status'), '', false);
    } finally { bundle.fill(0); }
  } catch (error) { status($('#vault-status'), error.message); }
  event.target.value = '';
});
$('#confirm-contact-button').addEventListener('click', async () => {
  if (!pendingContact || !account) return;
  if (!$('#safety-code-confirm').checked) return;
  const button = $('#confirm-contact-button'); button.disabled = true;
  try {
    const identity = pendingContact.identity;
    await putRecord({ id: `contact:${account}:${identity.toLowerCase()}`, identity, fingerprint: pendingContact.fingerprint, bundle: pendingContact.bundle });
    pendingContact = null; $('#contact-confirm').classList.add('hidden'); $('#safety-code-confirm').checked = false;
    await loadContacts(); status($('#vault-status'), t('contactSaved', { identity }), false);
  } catch (error) { status($('#vault-status'), error.message); }
  finally { button.disabled = false; }
});
$('#cancel-contact-button').addEventListener('click', () => {
  pendingContact = null; $('#contact-confirm').classList.add('hidden'); $('#safety-code-confirm').checked = false;
});
$('#safety-code-confirm').addEventListener('change', event => { $('#confirm-contact-button').disabled = !event.currentTarget.checked; });
$('#first-contact-button').addEventListener('click', () => openSettings(keys ? 'ready' : (vaultRecord ? 'unlock' : 'create')));
async function loadContacts() {
  const d = await db(); const records = await new Promise((resolve, reject) => {
    const r = d.transaction('records').objectStore('records').getAll(); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error);
  });
  const prefix = `contact:${account}:`;
  const scoped = records.filter(x => x.id.startsWith(prefix));
  const legacy = records.filter(x => x.id.startsWith('contact:') && x.id.split(':').length === 2);
  $('#legacy-contact-notice').classList.toggle('hidden', legacy.length === 0);
  contacts = scoped;
  contacts.sort((a, b) => a.identity.localeCompare(b.identity)); renderContacts(); renderRecipientOptions();
  $('#first-contact-setup').classList.toggle('hidden', contacts.length !== 0);
}
function renderContacts() {
  const list = $('#contact-list'); if (!list) return; list.replaceChildren();
  for (const contact of contacts) {
    const row = document.createElement('div'); row.className = 'contact-entry';
    const info = document.createElement('div'); info.append(document.createTextNode(contact.identity));
    const fp = document.createElement('small'); fp.textContent = `${t('safetyCodeLabel')} · ${safetyCode(contact.fingerprint)}`; info.append(fp);
    const remove = document.createElement('button'); remove.type = 'button'; remove.textContent = t('remove'); remove.addEventListener('click', async () => { await removeRecord(contact.id); await loadContacts(); status($('#vault-status'), t('contactRemoved'), false); });
    row.append(info, remove); list.append(row);
  }
  renderRecipientOptions();
}
function renderRecipientOptions() {
  const select = $('#recipient'); if (!select) return; select.replaceChildren(new Option(t('chooseContact'), ''));
  contacts.forEach(contact => select.add(new Option(contact.identity, contact.id)));
}

async function refreshMessages() {
  const data = await api(`/api/messages?folder=${encodeURIComponent(activeFolder)}`);
  const list = $('#message-list'); list.replaceChildren(); $('#folder-title').textContent = activeFolder === 'INBOX' ? t('inbox') : t('sent');
  $('#inbox-count').textContent = activeFolder === 'INBOX' ? (data.messages.filter(m => !m.seen).length || '') : '';
  $('#empty-list').classList.toggle('hidden', data.messages.length !== 0);
  for (const message of data.messages.slice().reverse()) {
    const button = document.createElement('button'); button.className = `message-row${message.seen ? '' : ' unread'}${message.uid === activeUid ? ' selected' : ''}`; button.type = 'button';
    button.dataset.uid = String(message.uid);
    const top = document.createElement('div'); top.className = 'row-top'; const from = document.createElement('span'); from.className = 'row-from'; from.textContent = activeFolder === 'Sent' ? t('toPrefix', { address: message.to || '' }) : message.from; const date = document.createElement('span'); date.className = 'row-date'; date.textContent = shortDate(message.date); top.append(from, date);
    const subject = document.createElement('div'); subject.className = 'row-subject'; subject.textContent = message.subject || t('encryptedMessage');
    const bottom = document.createElement('div'); bottom.className = 'row-bottom'; const preview = document.createElement('span'); preview.className = 'row-preview'; preview.textContent = t('signedVeil'); const seal = document.createElement('span'); seal.className = 'row-seal'; seal.textContent = t('sealed'); bottom.append(preview, seal);
    button.append(top, subject, bottom); button.addEventListener('click', () => openMessage(message.uid, button)); list.append(button);
  }
}
function shortDate(value) { if (!value) return ''; const d = new Date(value); return Number.isNaN(d.getTime()) ? '' : new Intl.DateTimeFormat(language === 'de' ? 'de-DE' : 'en-GB', { day: '2-digit', month: 'short' }).format(d); }
async function openMessage(uid, row) {
  clearAttachmentUrls();
  activeUid = uid; document.querySelectorAll('.message-row').forEach(el => el.classList.remove('selected')); row?.classList.add('selected');
  const response = await api(`/api/message?folder=${activeFolder}&uid=${uid}`); const raw = response.raw;
  const split = raw.indexOf('\r\n\r\n'); const heads = split >= 0 ? raw.slice(0, split) : ''; const body = split >= 0 ? raw.slice(split + 4).trim() : '';
  const head = name => heads.split('\r\n').find(line => line.toLowerCase().startsWith(`${name.toLowerCase()}:`))?.slice(name.length + 1).trim() || '';
  const info = { from: head('From'), to: head('To'), subject: head('Subject'), date: head('Date') };
  const view = $('#message-view'); view.replaceChildren(); $('#reader-empty').classList.add('hidden'); view.classList.remove('hidden'); $('.reader').classList.add('mobile-open');
  const toolbar = document.createElement('div'); toolbar.className = 'message-toolbar';
  const back = document.createElement('button'); back.className = 'back-mobile'; back.textContent = t('back'); back.addEventListener('click', () => $('.reader').classList.remove('mobile-open'));
  const del = document.createElement('button'); del.textContent = t('delete'); del.addEventListener('click', async () => { await api(`/api/delete?folder=${activeFolder}&uid=${uid}`, { method: 'POST' }); clearAttachmentUrls(); activeUid = null; $('.reader').classList.remove('mobile-open'); view.classList.add('hidden'); $('#reader-empty').classList.remove('hidden'); await refreshMessages(); }); toolbar.append(back, del);
  const title = document.createElement('h1'); title.textContent = info.subject || t('noSubject');
  const sender = document.createElement('div'); sender.className = 'sender-card'; const avatar = document.createElement('div'); avatar.className = 'avatar'; avatar.textContent = (info.from[0] || '?').toUpperCase(); const meta = document.createElement('div'); meta.className = 'sender-meta'; const strong = document.createElement('strong'); strong.textContent = info.from; const small = document.createElement('small'); small.textContent = t('recipient', { address: info.to }); meta.append(strong, small); const date = document.createElement('span'); date.className = 'message-date'; date.textContent = shortDate(info.date); sender.append(avatar, meta, date);
  const banner = document.createElement('div'); banner.className = 'seal-banner'; banner.textContent = t('checkingSignature');
  const bodyEl = document.createElement('div'); bodyEl.className = 'message-body'; bodyEl.textContent = t('openingMailbox');
  const attachmentsEl = document.createElement('section'); attachmentsEl.className = 'message-attachments'; view.append(toolbar, title, sender, banner, bodyEl, attachmentsEl);
  let envelope = null;
  try {
    envelope = decode64(body);
    const senderInfo = await cryptoCall('inspect', { envelope });
    const contact = contacts.find(c => c.identity.toLowerCase() === senderInfo.identity.toLowerCase());
    if (!contact || contact.fingerprint !== senderInfo.fingerprint) {
      banner.classList.add('untrusted'); banner.textContent = t('senderUntrusted', { identity: senderInfo.identity, fingerprint: safetyCode(senderInfo.fingerprint) });
      bodyEl.textContent = t('senderUntrustedHelp');
    } else if (!keys) {
      banner.textContent = t('trustedSender', { fingerprint: safetyCode(senderInfo.fingerprint) });
      bodyEl.textContent = t('unlockToRead');
    } else {
      const plaintext = await cryptoCall('open', { envelope, keys: keys.bytes, fingerprint: contact.fingerprint });
      try {
        const note = decodeNote(plaintext); let text = '';
        if (!note) text = dec.decode(plaintext);
        banner.textContent = t('verifiedSender', { fingerprint: safetyCode(senderInfo.fingerprint) });
        if (note) { title.textContent = note.subject || info.subject; bodyEl.textContent = note.body; renderAttachments(attachmentsEl, note.attachments); }
        else { const content = text.split('\r\n\r\n'); title.textContent = content[0]?.replace(/^Subject:\s*/i, '') || info.subject; bodyEl.textContent = content.slice(1).join('\r\n\r\n'); }
      } finally { plaintext.fill(0); }
    }
    if (activeFolder === 'INBOX') await api(`/api/seen?folder=${activeFolder}&uid=${uid}`, { method: 'POST' });
  } catch (error) { banner.classList.add('untrusted'); banner.textContent = t('messageOpenFailed'); bodyEl.textContent = localizeError(error.message); }
  finally { envelope?.fill(0); }
  if (activeFolder === 'INBOX') await refreshMessages();
}

document.querySelectorAll('.folder').forEach(button => button.addEventListener('click', async () => {
  clearAttachmentUrls();
  activeFolder = button.dataset.folder; activeUid = null; document.querySelectorAll('.folder').forEach(b => b.classList.toggle('active', b === button));
  $('#message-view').classList.add('hidden'); $('#reader-empty').classList.remove('hidden'); $('.reader').classList.remove('mobile-open'); await refreshMessages();
}));
$('#refresh-button').addEventListener('click', refreshMessages);
$('#attachments').addEventListener('change', event => {
  const files = event.currentTarget.files; const total = selectedFileBytes(files); const summary = $('#attachment-summary');
  if (files.length > MAX_ATTACHMENTS || total > MAX_NOTE_BYTES) {
    event.currentTarget.value = ''; status(summary, t('fileLimitError')); return;
  }
  status(summary, files.length ? t(files.length === 1 ? 'filesSelected' : 'filesSelectedPlural', { count: files.length, size: formatBytes(total) }) : '', false);
});
$('#compose-button').addEventListener('click', () => {
  if (!keys) { openSettings(vaultRecord ? 'unlock' : 'create'); status($('#vault-status'), t('unlockBeforeSend'), false); return; }
  if (!contacts.length) { openSettings('ready'); status($('#vault-status'), t('recipientContactNeeded'), false); return; }
  $('#compose-status').textContent = ''; $('#compose-form').reset(); $('#compose-dialog').showModal();
});
$('#compose-form').addEventListener('submit', async event => {
  event.preventDefault(); const button = $('#send-button'); const el = $('#compose-status'); const contact = contacts.find(c => c.id === $('#recipient').value);
  if (!contact || !keys) return status(el, t('contactOrVaultMissing'));
  button.disabled = true; let plaintext = null; let envelope = null; status(el, t('sealingMessage'), false);
  try {
    plaintext = await sealNote($('#subject').value.trim(), $('#body').value, [...$('#attachments').files]);
    envelope = await cryptoCall('seal', { keys: keys.bytes, contact: decode64(contact.bundle), plaintext });
    plaintext.fill(0);
    await api('/api/send', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: formBody({ recipient: contact.identity, subject: 'Encrypted message', content: encodeHex(envelope) }) });
    $('#compose-form').reset(); $('#attachment-summary').textContent = ''; $('#compose-dialog').close(); activeFolder = 'Sent'; document.querySelector('[data-folder="Sent"]').click();
  } catch (error) { status(el, error.message); }
  finally { plaintext?.fill(0); envelope?.fill(0); button.disabled = false; }
});

$('#logout-button').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch { }
  clearAttachmentUrls(); keys?.bytes.fill(0); keys = null; account = ''; activeUid = null; activeFolder = 'INBOX'; contacts = []; pendingContact = null;
  $('#contact-confirm').classList.add('hidden'); $('#safety-code-confirm').checked = false; $('#contact-file').value = '';
  document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
  $('#contact-list').replaceChildren(); $('#recipient').replaceChildren(); $('#account-label').textContent = '';
  $('#mail-view').classList.add('hidden'); $('#login-view').classList.remove('hidden'); $('#server-password').value = '';
  setLoginMode('open');
  $('#login-status').textContent = '';
  $('#message-list').replaceChildren(); $('#message-view').replaceChildren(); $('#message-view').classList.add('hidden'); $('#reader-empty').classList.remove('hidden');
});
$('#help-button').addEventListener('click', () => $('#info-dialog').showModal());
document.querySelectorAll('.close-dialog').forEach(button => button.addEventListener('click', () => button.closest('dialog').close()));
for (const dialog of document.querySelectorAll('dialog')) dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
function download(name, bytes, type) { const url = URL.createObjectURL(new Blob([bytes], { type })); const a = document.createElement('a'); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
