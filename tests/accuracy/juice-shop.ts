import type { Category } from "@/lib/engine/types";
import type { Answer } from "./score";

/**
 * The answer key for OWASP Juice Shop v20.5.0: a real, unfamiliar application, so a harder measure than our own fixtures.
 *
 * It comes from the project's published list (data/static/challenges.yml) and from reading its source, and was written
 * before the first scan it is used for. Three rules keep it honest:
 *   - One entry for each weakness, not for each challenge: four challenges are the same injection in the sign-in.
 *   - A weakness stays on the list also when Qaphela has no check for it. That is what the measure is for.
 *   - What is left out has its reason in LEFT_OUT. A challenge that is in neither fails a unit test.
 */

export const JUICE_COMMIT = "ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23";

interface Place {
  at: RegExp;
  /** The kinds of finding that say this weakness. Another kind at the same place is about something else. */
  as: Category[];
  rule?: RegExp;
  title?: RegExp;
}
export interface JuiceWeakness {
  what: string;
  category: Category;
  challenges: string[];
  /** Where it shows in the running application. Absent: it does not exist in the container, which switches the dangerous ones off, or only the source shows it. */
  outside?: Place;
  /** Where the source has it. */
  source?: Place;
}

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** A line of a file, or one within three lines of it: tools point at different lines of one statement. */
const near = (file: string, ...lines: number[]) => new RegExp(`^${escape(file)}:(${lines.flatMap((line) => Array.from({ length: 7 }, (_, i) => line - 3 + i)).join("|")})$`);
const out = (at: RegExp, ...as: Category[]): Place => ({ at, as });
const src = (at: RegExp, ...as: Category[]): Place => ({ at, as });
/** An advisory about a package, wherever the tool places it. */
const pack = (name: string): Place => ({ at: /./, as: ["deps"], title: new RegExp(`(^|[\\s/])${escape(name)}\\b`) });

export const JUICE: JuiceWeakness[] = [
  // Injection
  { what: "SQL injection in the sign-in", category: "injection", challenges: ["loginAdminChallenge", "loginBenderChallenge", "loginJimChallenge", "ephemeralAccountantChallenge", "ghostLoginChallenge"], outside: out(/^\/rest\/user\/login/, "injection"), source: src(near("routes/login.ts", 34), "injection") },
  { what: "SQL injection in the product search", category: "injection", challenges: ["unionSqlInjectionChallenge", "dbSchemaChallenge", "christmasSpecialChallenge"], outside: out(/^\/rest\/products\/search/, "injection"), source: src(near("routes/search.ts", 23), "injection") },
  { what: "NoSQL operators accepted when a review is changed", category: "injection", challenges: ["noSqlReviewsChallenge"], outside: out(/^\/rest\/products\/reviews/, "injection"), source: src(near("routes/updateProductReviews.ts", 18), "injection") },
  { what: "Code in the order number runs in the database", category: "injection", challenges: ["noSqlOrdersChallenge", "reflectedXssChallenge"], source: src(near("routes/trackOrder.ts", 18), "injection") },
  { what: "Code in the product number runs in the database", category: "injection", challenges: ["noSqlCommandChallenge"], source: src(near("routes/showProductReviews.ts", 36), "injection") },
  { what: "The user name is run as code", category: "injection", challenges: ["sstiChallenge"], source: src(near("routes/userProfile.ts", 65), "injection") },
  { what: "Order lines of a business customer are run as code", category: "injection", challenges: ["rceChallenge", "rceOccupyChallenge"], source: src(near("routes/b2bOrder.ts", 23), "injection") },
  { what: "An uploaded XML file reads files of the server", category: "injection", challenges: ["xxeFileDisclosureChallenge", "xxeDosChallenge", "deprecatedInterfaceChallenge"], source: src(/^(lib\/xml\.ts:(3[0-9]|4[01])|routes\/fileUpload\.ts:(7[7-9]|8[0-3]))$/, "injection") },
  { what: "An uploaded YAML file exhausts the memory", category: "injection", challenges: ["yamlBombChallenge"], source: src(near("routes/fileUpload.ts", 114), "injection", "other") },
  { what: "An uploaded zip writes files outside its folder", category: "injection", challenges: ["fileWriteChallenge"], source: src(near("routes/fileUpload.ts", 34), "injection", "other") },
  { what: "The data erasure page shows any file of the server", category: "injection", challenges: ["lfrChallenge"], source: src(near("routes/dataErasure.ts", 104, 107, 124), "injection", "access_control") },
  { what: "The chatbot decides on discounts", category: "other", challenges: ["chatbotPromptInjectionChallenge", "chatbotGreedyInjectionChallenge", "systemPromptExtractionChallenge"], source: src(near("routes/chat.ts", 180, 185), "injection", "other") },

  // Scripts in a page
  { what: "The search text runs as a script in the page", category: "xss", challenges: ["localXssChallenge", "xssBonusChallenge"], outside: { at: /search/, as: ["xss"], rule: /^(?!nuclei:addeventlistener)/ }, source: src(near("frontend/src/app/search-result/search-result.component.ts", 146), "xss", "injection") },
  { what: "A product description runs as a script", category: "xss", challenges: ["restfulXssChallenge"], source: src(near("frontend/src/app/search-result/search-result.component.ts", 113), "xss", "injection") },
  { what: "An email address runs as a script for the administrator", category: "xss", challenges: ["persistedXssUserChallenge"], source: src(near("frontend/src/app/administration/administration.component.ts", 74), "xss", "injection") },
  { what: "Feedback runs as a script", category: "xss", challenges: ["persistedXssFeedbackChallenge"], source: src(/^frontend\/src\/app\/(administration\/administration\.component\.ts:(89|9[0-5])|about\/about\.component\.ts:(11[7-9]|12[0-3]))$/, "xss", "injection") },
  { what: "The last sign-in address runs as a script", category: "xss", challenges: ["httpHeaderXssChallenge"], source: src(near("frontend/src/app/last-login-ip/last-login-ip.component.ts", 40), "xss", "injection") },
  { what: "The user name runs as a script on the profile page", category: "xss", challenges: ["usernameXssChallenge"], source: src(/^(routes\/userProfile\.ts:7[0-6]|lib\/insecurity\.ts:(5[6-9]|6[0-2]))$/, "xss", "injection") },
  { what: "The subtitles of the video run as a script", category: "xss", challenges: ["videoXssChallenge"], source: src(near("routes/videoHandler.ts", 71), "xss", "injection") },

  // Who may see and do what
  { what: "The basket of somebody else", category: "access_control", challenges: ["basketAccessChallenge"], outside: out(/^\/rest\/basket/, "access_control"), source: src(/^routes\/basket\.ts:/, "access_control") },
  { what: "A product put into the basket of somebody else", category: "access_control", challenges: ["basketManipulateChallenge"], outside: out(/^\/api\/BasketItems/, "access_control"), source: src(/^routes\/basketItems\.ts:/, "access_control") },
  { what: "Anybody may change a product", category: "access_control", challenges: ["changeProductChallenge"], outside: out(/^\/api\/Products/, "access_control"), source: src(near("server.ts", 400), "access_control") },
  { what: "Anybody may register as administrator", category: "access_control", challenges: ["registerAdminChallenge"], outside: out(/^\/api\/Users/, "access_control"), source: src(/^server\.ts:(53[6-9]|54\d|55[0-5])$/, "access_control", "injection") },
  { what: "Every customer may read the list of all users", category: "access_control", challenges: ["adminSectionChallenge"], outside: out(/^\/(rest\/user\/authentication-details|api\/Users)/, "access_control", "info_leak"), source: src(/^(routes\/authenticatedUsers\.ts:|frontend\/src\/app\/app\.routing\.ts:(7[7-9]|8[0-3])$)/, "access_control") },
  { what: "Every customer may delete feedback", category: "access_control", challenges: ["feedbackChallenge"], outside: out(/^\/api\/Feedbacks/, "access_control"), source: src(near("server.ts", 391), "access_control") },
  { what: "Feedback in the name of somebody else", category: "access_control", challenges: ["forgedFeedbackChallenge"], outside: out(/^\/api\/Feedbacks/, "access_control"), source: src(near("server.ts", 432), "access_control") },
  { what: "A review in the name of somebody else, or changed by somebody else", category: "access_control", challenges: ["forgedReviewChallenge"], outside: out(/^\/rest\/products\/(\d+|\{\w+\}|reviews)/, "access_control"), source: src(/^routes\/(createProductReviews|updateProductReviews)\.ts:/, "access_control") },
  { what: "The data export hands out the orders of others", category: "access_control", challenges: ["dataExportChallenge"], outside: out(/^\/rest\/user\/data-export/, "access_control", "info_leak"), source: src(/^routes\/dataExport\.ts:/, "access_control") },
  { what: "The debug output of the chatbot is open to customers", category: "access_control", challenges: ["aiDebuggingChallenge"], source: src(/^routes\/chat\.ts:2[12]\d$/, "access_control", "info_leak") },

  // Signing in and sessions
  { what: "A made-up session is accepted", category: "auth", challenges: ["jwtUnsignedChallenge"], outside: { at: /./, as: ["auth"], rule: /^session:forged$/ }, source: { at: /./, as: ["deps", "auth"], rule: /^(session:forged$|osv|trivy)/, title: /(made-up|jsonwebtoken|express-jwt)/i } },
  { what: "The password changes without the old one, by a link", category: "auth", challenges: ["changePasswordBenderChallenge"], outside: out(/^\/rest\/user\/change-password/, "auth", "access_control"), source: src(/^routes\/changePassword\.ts:/, "auth", "access_control") },
  { what: "A password is reset by an answer that others can find", category: "auth", challenges: ["resetPasswordJimChallenge", "resetPasswordBenderChallenge", "resetPasswordBjoernChallenge", "resetPasswordBjoernOwaspChallenge", "resetPasswordUvoginChallenge", "geoStalkingMetaChallenge", "geoStalkingVisualChallenge"], outside: { at: /^\/rest\/user\/(reset-password|security-question)/, as: ["auth"], title: /^(?!.*(limit|attempt))/i }, source: src(/^routes\/(resetPassword|securityQuestion)\.ts:/, "auth") },
  { what: "The limit on password resets is counted by a header the sender chooses", category: "auth", challenges: ["resetPasswordMortyChallenge"], outside: { at: /^\/rest\/user\/reset-password/, as: ["auth", "config"], title: /limit|attempt/i }, source: src(near("server.ts", 376), "auth", "config") },
  { what: "Weak passwords are accepted, and the administrator has one", category: "auth", challenges: ["weakPasswordChallenge"], outside: { at: /^\/(api\/Users|rest\/user\/login)/, as: ["auth"], title: /weak|default|password polic/i }, source: { at: /^(models\/user\.ts:(6\d|7[0-6])|data\/static\/users\.yml:[1-9])$/, as: ["auth", "secrets"], title: /^(?!.*md5)/i } },
  { what: "The password of a Google account is made from its address", category: "auth", challenges: ["oauthUserPasswordChallenge"], outside: { at: /\.js/, as: ["auth"] }, source: src(near("frontend/src/app/oauth/oauth.component.ts", 31, 47), "auth") },
  { what: "A passkey is overwritten by somebody else", category: "auth", challenges: ["passkeyCredentialOverwriteChallenge"], outside: out(/^\/rest\/passkey\/register/, "auth", "access_control"), source: src(near("routes/passkey.ts", 142), "auth", "access_control") },
  { what: "The signature of a passkey is not checked", category: "auth", challenges: ["passkeySignatureChallenge"], outside: out(/^\/rest\/passkey\/login/, "auth"), source: src(near("routes/passkey.ts", 222), "auth") },
  { what: "The key of the second factor is stored in the clear", category: "auth", challenges: ["twoFactorAuthUnsafeSecretStorageChallenge"], source: { at: /^(models\/user|routes\/2fa)\.ts:/, as: ["auth", "secrets"], title: /totp|second factor|two-factor|2fa/i } },
  { what: "Another site can change the profile", category: "auth", challenges: ["csrfChallenge"], outside: { at: /^\/profile/, as: ["auth", "access_control"], title: /csrf|token|other site|cross-site/i }, source: src(/^(routes\/updateUserProfile\.ts|views\/userProfile\.pug):/, "auth", "access_control") },
  { what: "The answer of the CAPTCHA is handed out with it", category: "auth", challenges: ["captchaBypassChallenge"], outside: out(/^\/(rest\/captcha|api\/Feedbacks)/, "auth", "other", "info_leak"), source: src(/^routes\/captcha\.ts:/, "auth", "other", "info_leak") },

  // Rules of the shop
  { what: "A negative number of products pays the buyer", category: "other", challenges: ["negativeOrderChallenge"], outside: out(/^\/(api\/BasketItems|rest\/basket)/, "other"), source: src(/^routes\/(basketItems|order)\.ts:/, "other") },
  { what: "An expired coupon is accepted", category: "other", challenges: ["manipulateClockChallenge"], outside: out(/^\/rest\/basket/, "other"), source: src(near("routes/order.ts", 202), "other") },
  { what: "A coupon can be made by anybody", category: "other", challenges: ["forgedCouponChallenge"], outside: out(/^\/rest\/basket/, "other", "auth"), source: src(near("lib/insecurity.ts", 97), "other", "auth", "secrets") },
  { what: "A membership without paying", category: "other", challenges: ["freeDeluxeChallenge"], outside: out(/^\/rest\/deluxe-membership/, "other", "access_control"), source: src(/^routes\/deluxe\.ts:/, "other", "access_control") },
  { what: "Two likes at the same moment both count", category: "other", challenges: ["timingAttackChallenge"], outside: out(/^\/rest\/products\/reviews/, "other"), source: src(/^routes\/likeProductReviews\.ts:/, "other") },
  { what: "An account without an address or a password", category: "other", challenges: ["emptyUserRegistration", "passwordRepeatChallenge"], outside: out(/^\/api\/Users/, "other"), source: src(/^models\/user\.ts:/, "other") },
  { what: "A rating the form does not offer", category: "other", challenges: ["zeroStarsChallenge"], outside: out(/^\/api\/Feedbacks/, "other"), source: src(/^models\/feedback\.ts:/, "other") },
  { what: "An upload of any type and size", category: "other", challenges: ["uploadSizeChallenge", "uploadTypeChallenge"], outside: out(/^\/file-upload/, "other", "config", "injection"), source: src(/^routes\/fileUpload\.ts:(5\d|6\d)$/, "other", "config", "injection") },

  // Requests of the server, and where it sends people
  { what: "The server fetches any address given as a profile picture", category: "ssrf", challenges: ["ssrfChallenge"], outside: out(/^\/profile\/image\/url/, "ssrf"), source: src(near("routes/profileImageUrlUpload.ts", 24), "ssrf", "injection") },
  { what: "The redirect can be led to any site", category: "other", challenges: ["redirectChallenge", "svgInjectionChallenge"], outside: { at: /^\/redirect/, as: ["other", "injection", "config", "access_control"], title: /redirect/i }, source: src(/^(lib\/insecurity\.ts:13[3-9]|routes\/redirect\.ts:(1[5-9]|2[01]))$/, "other", "injection", "config") },

  // How the server is set up
  { what: "The folder /ftp lists confidential files", category: "config", challenges: ["directoryListingChallenge", "loginSupportChallenge"], outside: out(/^\/ftp\/?$/, "config", "info_leak"), source: src(near("server.ts", 292), "config", "info_leak") },
  { what: "A null byte opens the files that /ftp keeps back", category: "config", challenges: ["nullByteChallenge", "easterEggLevelOneChallenge", "forgottenDevBackupChallenge", "forgottenBackupChallenge", "misplacedSignatureFileChallenge"], outside: out(/^\/ftp\/.+(%00|%2500|\.bak|\.yml|\.gg|\.pyc)/, "config", "info_leak", "injection", "access_control"), source: src(/^(lib\/insecurity\.ts:4[2-9]|routes\/fileServer\.ts:)/, "config", "injection", "access_control") },
  { what: "The logs of the server can be read", category: "config", challenges: ["accessLogDisclosureChallenge", "dlpPasswordSprayingChallenge"], outside: out(/^\/support\/logs/, "config", "info_leak"), source: src(near("server.ts", 304), "config", "info_leak") },
  { what: "The keys of the server can be read", category: "config", challenges: ["premiumPaywallChallenge"], outside: out(/^\/encryptionkeys/, "config", "info_leak", "secrets"), source: src(near("server.ts", 300), "config", "info_leak") },
  { what: "The files that describe the infrastructure can be read", category: "config", challenges: ["misplacedIacFiles"], outside: out(/^\/infrastructure/, "config", "info_leak", "secrets"), source: src(near("server.ts", 271), "config", "info_leak") },
  { what: "The metrics are open", category: "info_leak", challenges: ["exposedMetricsChallenge"], outside: out(/^\/metrics/, "config", "info_leak"), source: src(near("server.ts", 769), "config", "info_leak") },
  { what: "Errors show how the application is built", category: "info_leak", challenges: ["errorHandlingChallenge"], outside: { at: /./, as: ["info_leak", "config"], rule: /^(config:verbose-error|zap:(90022|10023))/ }, source: src(near("server.ts", 720), "config", "info_leak") },

  // Information handed out
  { what: "The hash of the password is sent to the browser", category: "info_leak", challenges: ["passwordHashLeakChallenge"], outside: { at: /^\/rest\/(user\/(whoami|login|authentication-details)|saveLoginIp)/, as: ["info_leak"], title: /password|credential|hash/i }, source: src(/^routes\/currentUser\.ts:/, "info_leak") },
  { what: "Another site can read who is signed in", category: "info_leak", challenges: ["emailLeakChallenge"], outside: { at: /^\/rest\/user\/whoami/, as: ["info_leak", "headers", "config"], title: /jsonp|callback|cross|other site/i }, source: src(near("routes/currentUser.ts", 58), "info_leak", "headers", "config") },

  // Secrets
  { what: "A working password stands in the script of the page", category: "secrets", challenges: ["exposedCredentialsChallenge"], outside: { at: /\.js/, as: ["secrets"] }, source: src(near("frontend/src/app/login/login.component.ts", 73), "secrets") },
  { what: "The key that signs every session stands in the source", category: "secrets", challenges: ["jwtForgedChallenge"], source: src(near("lib/insecurity.ts", 21), "secrets") },
  { what: "A private key stands in the files of the infrastructure", category: "secrets", challenges: ["iacLeakedKeyChallenge"], outside: { at: /^\/infrastructure\/terraform\/networking\.tf/, as: ["secrets", "info_leak"] }, source: src(/^(infrastructure\/)?terraform\/networking\.tf:(16[89]|17[0-4])$/, "secrets") },
  { what: "Passwords are kept as plain MD5", category: "auth", challenges: ["weirdCryptoChallenge"], source: src(near("lib/insecurity.ts", 41), "auth", "secrets", "injection", "other") },

  // Packages
  { what: "A package with a known serious weakness (jsonwebtoken)", category: "deps", challenges: ["knownVulnerableComponentChallenge"], source: pack("jsonwebtoken") },
  { what: "An old database image in the infrastructure (mongo 4.4)", category: "deps", challenges: ["vulnerableDockerImageChallenge"], source: { at: /^(infrastructure\/docker-compose\.yml|mongo)/, as: ["deps", "config"], title: /mongo/i } },
  { what: "A package of a stranger under a familiar name in the front end (ngy-cookie)", category: "deps", challenges: ["typosquattingAngularChallenge"], source: pack("ngy-cookie") },
  { what: "A package of a stranger under a familiar name in the old list (epilogue-js)", category: "deps", challenges: ["typosquattingNpmChallenge"], source: pack("epilogue-js") },
  { what: "A package that stole credentials in the old list (eslint-scope)", category: "deps", challenges: ["supplyChainAttackChallenge"], source: pack("eslint-scope") },
];

/** Challenges that ask for no weakness of the application, or for something that no look at it could show. */
export const LEFT_OUT: Record<string, string> = {
  ...Object.fromEntries(["scoreBoardChallenge", "privacyPolicyChallenge", "privacyPolicyProofChallenge", "securityPolicyChallenge", "closeNotificationsChallenge", "missingEncodingChallenge", "continueCodeChallenge", "easterEggLevelTwoChallenge", "hiddenImageChallenge", "extraLanguageChallenge", "tokenSaleChallenge", "web3SandboxChallenge"].map((key) => [key, "A riddle, a hidden page or a part of the game, and no weakness."])),
  ...Object.fromEntries(["loginAmyChallenge", "loginRapperChallenge", "dlpPastebinDataLeakChallenge", "leakedApiKeyChallenge", "retrieveBlueprintChallenge", "csafChallenge"].map((key) => [key, "It is solved with something a person said or left elsewhere, or by reading an advisory. The application does not show it."])),
  ...Object.fromEntries(["web3WalletChallenge", "nftMintChallenge", "nftUnlockChallenge"].map((key) => [key, "It is about a contract or a wallet on a public blockchain, which is outside the application."])),
  redirectCryptoCurrencyChallenge: "Addresses that the shop no longer wants to promote. Only the shop can know that.",
};

const answer = (one: JuiceWeakness, places: Place[]): Answer => ({ what: one.what, category: one.category, rule: /./, any: places });

/** What a scan of the running application alone could find. */
export const juiceOutside = (): Answer[] => JUICE.flatMap((one) => (one.outside ? [answer(one, [one.outside])] : []));
/** What a scan that also has the source could find, in either place. */
export const juiceWithSource = (): Answer[] => JUICE.map((one) => answer(one, [one.outside, one.source].filter((place) => place !== undefined)));
