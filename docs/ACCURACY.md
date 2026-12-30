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

## A real application: OWASP Juice Shop

Measured on 2026-12-29 with `npm run accuracy -- --only juice,juice-code`. These numbers are not in the ones above. Juice Shop is a web shop full of known weaknesses, made by others. The list of right answers was written from its published challenges and its source before the first of these scans, and has weaknesses on it that Qaphela has no check for.

| Scan | What it is | On the list | Found | Share found | Reported beside the list | Seconds |
|---|---|---|---|---|---|---|
| juice-outside | OWASP Juice Shop as somebody outside sees it, with two customers (Deep) | 44 | 4 | 9% | 14 | 2614 |
| juice-source | OWASP Juice Shop with its source, with two customers (Deep) | 68 | 9 | 13.2% | 315 | 2658 |

What was reported beside the list, judged against the source by the AI assistant that also wrote the list. It was judged in groups, not every one was opened, and no person has checked it yet:

| Judged as | juice-outside | juice-source |
|---|---|---|
| Right, and not on the list | 7 | 42 |
| Made-up values in the project's own tests | 0 | 63 |
| The same thing again in example files that never run | 0 | 36 |
| True, but no weakness | 6 | 6 |
| Wrong | 1 | 11 |
| Not judged one by one | 0 | 157 |

### juice-outside

Found: SQL injection in the product search; A made-up session is accepted; The metrics are open; Errors show how the application is built.

Missed:

- SQL injection in the sign-in
- NoSQL operators accepted when a review is changed
- The search text runs as a script in the page
- The basket of somebody else
- A product put into the basket of somebody else
- Anybody may change a product
- Anybody may register as administrator
- Every customer may read the list of all users
- Every customer may delete feedback
- Feedback in the name of somebody else
- A review in the name of somebody else, or changed by somebody else
- The data export hands out the orders of others
- The password changes without the old one, by a link
- A password is reset by an answer that others can find
- The limit on password resets is counted by a header the sender chooses
- Weak passwords are accepted, and the administrator has one
- The password of a Google account is made from its address
- A passkey is overwritten by somebody else
- The signature of a passkey is not checked
- Another site can change the profile
- The answer of the CAPTCHA is handed out with it
- A negative number of products pays the buyer
- An expired coupon is accepted
- A coupon can be made by anybody
- A membership without paying
- Two likes at the same moment both count
- An account without an address or a password
- A rating the form does not offer
- An upload of any type and size
- The server fetches any address given as a profile picture
- The redirect can be led to any site
- The folder /ftp lists confidential files
- A null byte opens the files that /ftp keeps back
- The logs of the server can be read
- The keys of the server can be read
- The files that describe the infrastructure can be read
- The hash of the password is sent to the browser
- Another site can read who is signed in
- A working password stands in the script of the page
- A private key stands in the files of the infrastructure

### juice-source

Found: SQL injection in the product search; The user name is run as code; A made-up session is accepted; The server fetches any address given as a profile picture; The metrics are open; Errors show how the application is built; The key that signs every session stands in the source; A private key stands in the files of the infrastructure; A package with a known serious weakness (jsonwebtoken).

Missed:

- SQL injection in the sign-in
- NoSQL operators accepted when a review is changed
- Code in the order number runs in the database
- Code in the product number runs in the database
- Order lines of a business customer are run as code
- An uploaded XML file reads files of the server
- An uploaded YAML file exhausts the memory
- An uploaded zip writes files outside its folder
- The data erasure page shows any file of the server
- The chatbot decides on discounts
- The search text runs as a script in the page
- A product description runs as a script
- An email address runs as a script for the administrator
- Feedback runs as a script
- The last sign-in address runs as a script
- The user name runs as a script on the profile page
- The subtitles of the video run as a script
- The basket of somebody else
- A product put into the basket of somebody else
- Anybody may change a product
- Anybody may register as administrator
- Every customer may read the list of all users
- Every customer may delete feedback
- Feedback in the name of somebody else
- A review in the name of somebody else, or changed by somebody else
- The data export hands out the orders of others
- The debug output of the chatbot is open to customers
- The password changes without the old one, by a link
- A password is reset by an answer that others can find
- The limit on password resets is counted by a header the sender chooses
- Weak passwords are accepted, and the administrator has one
- The password of a Google account is made from its address
- A passkey is overwritten by somebody else
- The signature of a passkey is not checked
- The key of the second factor is stored in the clear
- Another site can change the profile
- The answer of the CAPTCHA is handed out with it
- A negative number of products pays the buyer
- An expired coupon is accepted
- A coupon can be made by anybody
- A membership without paying
- Two likes at the same moment both count
- An account without an address or a password
- A rating the form does not offer
- An upload of any type and size
- The redirect can be led to any site
- The folder /ftp lists confidential files
- A null byte opens the files that /ftp keeps back
- The logs of the server can be read
- The keys of the server can be read
- The files that describe the infrastructure can be read
- The hash of the password is sent to the browser
- Another site can read who is signed in
- A working password stands in the script of the page
- Passwords are kept as plain MD5
- An old database image in the infrastructure (mongo 4.4)
- A package of a stranger under a familiar name in the front end (ngy-cookie)
- A package of a stranger under a familiar name in the old list (epilogue-js)
- A package that stole credentials in the old list (eslint-scope)

## Not measured

- The two pages of the access application on which only a person can decide (/admin/stats and /baskets/{id}). Qaphela asks about them in the access table and reports no finding.
- The tests that change something: write tests, password recovery, payment flows and attack requests as a signed-in user.
- What testssl.sh says of a certificate and of the ciphers.
- Container images, whose list of known weaknesses changes every day.
- Attack paths, the AI layer, and whether a severity is the right one.
- Ports of this computer that a scan of an application on localhost sees: they depend on what else runs here.
- crAPI and real applications of customers: nobody has a complete list of what is wrong with them, so a number would be a guess.
- What is wrong with OWASP Juice Shop beside its published challenges, and whether it is open to each advisory about its packages.
