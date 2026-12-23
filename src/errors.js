// Turns a pasted browser or Windows error into a cause and steps. The text is
// only compared here. It is never stored, sent or added to the report.
// Names and meanings: Chromium net_error_list.h, Mozilla NSS SSLerrs.h and
// SECerrs.h, and Microsoft’s IIS status code list.

const REOPEN = "Close every browser window. Take the card out, put it back in, wait 10 seconds and open the site again.";
const PICK = "In the certificate list, choose the PIV Authentication certificate.";
const KEY_TEST = "Run the local authentication test above. If it passes, your card and driver work, so contact the site’s support desk.";
const SCANNING = "Look in your security software for web or encrypted connection scanning. It can block CAC sign-in. Add an exception for the site. On a managed computer, ask your support desk.";
const NETWORK = "Some DoD sites open only from a government network or an approved VPN. Ask the site’s support desk.";

const ERRORS = [
  {
    match: /no client certificate presented|\b403\.7\b|SSL_CLIENT_AUTH_CERT_NEEDED|BAD_SSL_CLIENT_AUTH_CERT|SSL_ERROR_(NO_CERTIFICATE|RX_CERTIFICATE_REQUIRED_ALERT|HANDSHAKE_FAILURE_ALERT)/i,
    title: "The site didn’t get a usable certificate",
    setup: true,
    steps: [REOPEN, PICK, "Try an InPrivate or Incognito window. It forgets earlier certificate choices and turns off most extensions.", SCANNING],
  },
  {
    match: /\b403\.13\b|SSL_ERROR_REVOKED_CERT_ALERT/i,
    title: "The site says that your certificate was revoked",
    office: true,
    steps: ["Check that you use your newest CAC. An older card’s certificates can be revoked when you get a new one.", "If this is your newest CAC, contact your ID card office."],
  },
  {
    match: /\b403\.17\b|SSL_ERROR_EXPIRED_CERT_ALERT/i,
    title: "The site says that your certificate has expired",
    office: true,
    steps: ["Check the date and time on this computer.", "In the certificate list, choose a certificate with a current date.", "If your CAC certificate has expired, contact your ID card office."],
  },
  {
    match: /\b403\.16\b|SSL_ERROR_(UNKNOWN_CA_ALERT|BAD_CERT_ALERT|CERTIFICATE_UNKNOWN_ALERT)/i,
    title: "The site doesn’t trust the certificate that you chose",
    steps: [REOPEN, PICK, "If the site rejects that certificate too, contact its support desk. The site may not have the newest DoD certificates."],
  },
  {
    match: /SSL_ERROR_ACCESS_DENIED_ALERT/i,
    title: "Your certificate is valid, but the site refused access",
    steps: ["Your CAC works. The site doesn’t accept your account yet.", "Ask the site’s support desk to register or approve your account."],
  },
  {
    match: /SSL_CLIENT_AUTH_(SIGNATURE_FAILED|PRIVATE_KEY_ACCESS_DENIED|CERT_NO_PRIVATE_KEY|CERT_BAD_FORMAT|NO_COMMON_ALGORITHMS)|SSL_ERROR_SIGN_HASHES_FAILURE|SEC_ERROR_NO_KEY/i,
    title: "The browser found your certificate but couldn’t use its key",
    setup: true,
    steps: ["If Windows rejected your PIN, stop. More wrong attempts can block the card.", REOPEN, KEY_TEST],
  },
  {
    match: /CERT_AUTHORITY_INVALID|SEC_ERROR_UNKNOWN_ISSUER/i,
    title: "This computer doesn’t trust the website’s certificate",
    setup: true,
    steps: ["Don’t continue past the warning. Check the site address for errors.", "If the site address is correct, check that the DoD root certificates check above has passed.", "If the check has passed, contact the site’s support desk."],
  },
  {
    match: /CERT_DATE_INVALID|SEC_ERROR_EXPIRED_(ISSUER_)?CERTIFICATE/i,
    title: "A date is wrong on this computer or on the website",
    steps: ["Don’t continue past the warning.", "Check the date, time and time zone on this computer.", "If they’re correct, the website’s certificate may have expired. Contact its support desk."],
  },
  {
    match: /CERT_COMMON_NAME_INVALID|SSL_ERROR_BAD_CERT_DOMAIN/i,
    title: "The website’s certificate is for a different address",
    steps: ["Stop. Don’t enter a PIN or password.", "Type the site address again. Don’t use a link from an email.", "On public Wi-Fi, open the network’s sign-in page first."],
  },
  {
    match: /SSL_PROTOCOL_ERROR|SSL_VERSION_OR_CIPHER_MISMATCH/i,
    title: "The secure connection failed",
    steps: [REOPEN, SCANNING, "Update your browser and Windows."],
  },
  {
    match: /NAME_NOT_RESOLVED|DNS_PROBE|INET_E_RESOURCE_NOT_FOUND|SERVER NOT FOUND/i,
    title: "This computer couldn’t find the website",
    steps: ["Check the site address and check that another website opens.", NETWORK],
  },
  {
    match: /ERR_(CONNECTION_(TIMED_OUT|RESET|CLOSED|REFUSED|FAILED|ABORTED)|TIMED_OUT|ADDRESS_UNREACHABLE|EMPTY_RESPONSE)/i,
    title: "The website didn’t answer",
    steps: ["Check that another website opens.", NETWORK, SCANNING],
  },
  {
    match: /session could not be established/i,
    title: "The site couldn’t start your session",
    steps: [REOPEN, PICK, "Try an InPrivate or Incognito window. If this continues, contact the site’s support desk."],
  },
  {
    match: /2148073485|0x8009000D|key does not exist/i,
    title: "The program couldn’t find the key for your signature",
    steps: ["Close the program. Take the card out, put it back in, wait 10 seconds and open the program again.", "Sign with a certificate from the card that is in the reader now. An older card’s certificate can still be in the list."],
  },
  {
    match: /cannot perform the requested operation|requires a different smart card/i,
    title: "The certificate that you chose doesn’t match this card",
    steps: [REOPEN, PICK, "Don’t choose a certificate from an older CAC."],
  },
  {
    match: /\b403\b|access (is |was )?denied|forbidden/i,
    title: "The site refused access",
    steps: ["Your CAC may work correctly. The site can refuse an account that isn’t registered or approved.", REOPEN, NETWORK],
  },
];

// Longer than any real error line, and short enough to match quickly.
const MAX_TEXT = 2000;

export function explain(text, model) {
  const found = ERRORS.find(e => e.match.test(String(text).slice(0, MAX_TEXT)));
  if (!found) return null;
  const steps = [...found.steps];
  if (found.setup && model.first) steps.unshift("Fix this check first: " + model.first.label + ". " + model.first.result[2]);
  return { title: found.title, steps, office: !!found.office };
}
