# How accurate Qaphela is

Measured on 2026-12-29 with `npm run accuracy`: 23 whole scans of applications that were built with known mistakes, and of copies of them without. This file is written by that command. Do not edit it by hand.

**123 of 123 planted mistakes were found (100%). 0 things were reported that are not so.**

These numbers are about mistakes that we planted ourselves, and Qaphela was built with them at hand. They show that nothing got worse and where a check fails. They do not say that the same share of the mistakes in an unknown application is found.

## By kind of weakness

| Kind | Planted | Found | Missed | False alarms | Share found | Share of reports that is right |
|---|---|---|---|---|---|---|
| Who may see and do what | 26 | 26 | 0 | 0 | 100% | 100% |
| Signing in and sessions | 6 | 6 | 0 | 0 | 100% | 100% |
| How the server is set up | 13 | 13 | 0 | 0 | 100% | 100% |
| Packages with known weaknesses | 10 | 10 | 0 | 0 | 100% | 100% |
| Headers and cookies | 5 | 5 | 0 | 0 | 100% | 100% |
| Information handed out | 8 | 8 | 0 | 0 | 100% | 100% |
| Injection and unsafe code | 30 | 30 | 0 | 0 | 100% | 100% |
| Services beside the application | 13 | 13 | 0 | 0 | 100% | 100% |
| Other | 2 | 2 | 0 | 0 | 100% | 100% |
| Secrets in the source | 1 | 1 | 0 | 0 | 100% | 100% |
| Requests the server can be made to send | 1 | 1 | 0 | 0 | 100% | 100% |
| Encryption on the way | 6 | 6 | 0 | 0 | 100% | 100% |
| Scripts in a page | 2 | 2 | 0 | 0 | 100% | 100% |
| **All** | 123 | 123 | 0 | 0 | 100% | 100% |

What is true of a target but was not planted, such as a missing header, is counted neither as found nor as a false alarm, so it cannot make the numbers look better.

## By target

| Target | What it is | Planted | Found | False alarms | Asked a person | Seconds |
|---|---|---|---|---|---|---|
| access-weak | An application whose pages forget to ask whose record it is, with three accounts and its source | 7 | 7 | 0 | 0 | 578 |
| access-safe | The same application with every check in place | 0 | 0 | 0 | 0 | 574 |
| sessions-weak | An application that believes request headers and handles sessions badly, behind a cache | 14 | 14 | 0 | 0 | 170 |
| sessions-safe | The same application with headers and sessions handled well | 0 | 0 | 0 | 0 | 183 |
| till-weak | A till whose payment pages open for people who are not led there | 3 | 3 | 0 | 0 | 241 |
| till-safe | The same till with its checks in place | 0 | 0 | 0 | 0 | 241 |
| setup-careless | A site that hands out files of its server | 6 | 6 | 0 | 0 | 80 |
| setup-safe | The same site with all of that closed | 0 | 0 | 0 | 0 | 83 |
| setup-answers-everything | A site that answers every address with its front page | 0 | 0 | 0 | 0 | 80 |
| data-open | A site that hands its customers to a visitor | 4 | 4 | 0 | 1 | 121 |
| data-safe | The same site that asks for a sign-in first | 0 | 0 | 0 | 1 | 129 |
| attacks-weak | A small site with a script, a request and an error that a visitor can cause (Deep) | 7 | 7 | 0 | 0 | 324 |
| lookalikes | One of each that is so, and one that only looks so (Deep) | 2 | 2 | 0 | 0 | 231 |
| shop-weak | A shop over a real database, with its source, its packages and its history (Deep) | 31 | 31 | 0 | 0 | 244 |
| shop-safe | The same shop that hands values over as values (Deep) | 0 | 0 | 0 | 0 | 152 |
| source-nextjs | The source of a Next.js application, every mistake with its safe way beside it | 8 | 8 | 0 | 0 | 89 |
| source-laravel | The source of a Laravel application, every mistake with its safe way beside it | 11 | 11 | 0 | 0 | 97 |
| source-yii | The source of a Yii application with actions that nobody guards | 7 | 7 | 0 | 0 | 83 |
| payment-pages | A shop with payment pages that load scripts of others | 6 | 6 | 0 | 0 | 207 |
| services-open | A server with thirteen services open beside the application | 13 | 13 | 0 | 0 | 102 |
| services-safe | The same services closed, and servers that only look like them | 0 | 0 | 0 | 0 | 97 |
| traffic-leaky | An application that signs in to its own services in the clear | 4 | 4 | 0 | 0 | 118 |
| traffic-quiet | The same application over TLS | 0 | 0 | 0 | 0 | 65 |

## Missed

Nothing.

## False alarms

None.

## Not measured

- The two pages of the access application on which only a person can decide (/admin/stats and /baskets/{id}). Qaphela asks about them in the access table and reports no finding.
- The tests that change something: write tests, password recovery, payment flows and attack requests as a signed-in user.
- What testssl.sh says of a certificate and of the ciphers.
- Container images, whose list of known weaknesses changes every day.
- Attack paths, the AI layer, and whether a severity is the right one.
- Ports of this computer that a scan of an application on localhost sees: they depend on what else runs here.
- OWASP Juice Shop, crAPI and real applications: nobody has a complete list of what is wrong with them, so a number would be a guess.
