# Nuclei network templates: the reviewed list

**Status: reviewed and accepted by the owner on 2026-12-29, as advised: the proxy sends the checks, all 11 of list A,
and B1 and B2 of list B. B3 and B4 are left out. Built 2026-12-29, approved 2026-12-29: see "What building it changed" at the end.**

Phase 8 of the roadmap asks for nuclei's network templates against the services a scan finds. This is the short
list, with what each template sends, what an answer proves, and what is advised.

## What was decided

1. **How they run.** Advised: the egress proxy sends the template's bytes itself. See the next part.
2. **List A**, 11 checks that only read. Advised: accept all.
3. **List B**, 4 checks that enter a service without a password. Advised: accept 2, leave 2 out.

## How they would run

Nuclei opens its own TCP connections, and a scan network has no way out but the egress proxy. Running nuclei here
would need a relay that lets a tool choose a port, which is what the open ports check was built to avoid.

Each check on this list is one short line and one answer. The proxy already does exactly that for Redis, Memcached,
Elasticsearch and the Docker API (`HELLOS` in `scanner-images/egress-proxy/ports.ts`). Advised is to add these lines
there, each with a comment that names the template it came from. The host stays fixed, the rate and the request
budget of the scan hold, and no new image is needed. The templates are under the MIT licence, which allows this if
its notice is kept.

The price: they do not arrive by themselves with a new release of the templates. A person adds them.

## List A: only reads. Advised: accept

"Now" is what a scan says today about the port. A severity is the one advised for a service that the network
reaches; one that listens on this computer only is rated lower, as today.

| # | Template | Port | What is sent | What an answer proves | Now | Advised |
|---|---|---|---|---|---|---|
| A1 | `mongodb-unauth` | 27017 | `getLog` for the start-up warnings | MongoDB answers an administration command without a password | open port | high |
| A2 | `exposed-zookeeper` | 2181 | `envi` | ZooKeeper shows its environment to anybody | open port | high |
| A3 | `kafka-topics-list` | 9092 | a request for the list of topics | Kafka lists its topics without a sign-in | open port | high |
| A4 | `jdwp-detect` | 5005, new | `JDWP-Handshake` | a Java debug port is open, on which anybody can run code | not asked | critical |
| A5 | `rsync-list-modules` | 873 | the rsync greeting and an empty line | rsync lists its shared folders to anybody | open port | medium |
| A6 | `clamav-unauth` | 3310, new | `SCAN` of a path that does not exist | the virus scanner takes commands from anybody, and one of its commands stops it | not asked | medium |
| A7 | `beanstalk-service` | 11300, new | `stats` | the queue serves anybody: it has no password at all | not asked | high |
| A8 | `apache-dubbo-unauth` | 20880, new | `help` | the console of a Java service answers anybody | not asked | high |
| A9 | `checkmk-info-disclosure` | 6556, new | an empty line | the monitoring agent describes the whole server to anybody | not asked | medium |
| A10 | `erlang-daemon` | 4369 | a request for names | the names and ports of Erlang programs, such as RabbitMQ | open port | low |
| A11 | `smtp-commands-enum` | 25, 587 | `EHLO x`, then `QUIT` | whether the mail server offers encryption (STARTTLS) | open port | low when it does not |

What would be changed from the template, and why:

- **A2:** only its first question. The second opens a session, which ZooKeeper writes to its log. ZooKeeper 3.5 and
  later refuse `envi` unless it is allowed, so on those the port stays an open port.
- **A3:** our own reading of the answer. The template takes any IP address in it as a match, which is too little for
  a high finding. The newest Kafka versions may refuse this old form of the request.
- **A4:** only the handshake. A debug port takes one debugger at a time, so for that moment a developer could not
  connect, and a program that waits for a debugger before it starts could start. The template calls this
  information. It is rated here by what the port allows.
- **A5:** the template is a script. Only the line it sends is used.
- **A9:** the agent answers with details of the server. Only the first line would be kept as evidence.
- **A11:** only its first question. The template lists commands; the reading for STARTTLS would be ours.

Port 5005, 3310, 11300, 20880 and 6556 would join the 66 ports that Standard asks.

## List B: enters without a password. A decision of its own

The scan promises today that it never signs in to a service and never guesses a password. These are at that border.

| # | Template | Port | What is sent | Advised |
|---|---|---|---|---|
| B1 | `unauth-psql` | 5432 | "I am `postgres`", with no password. The template then lists the databases: that part would be left out | **accept**, high |
| B2 | `mqtt-uauth-broker` | 1883 | a connection with no name and no password. The template then subscribes to system messages: that part would be left out | **accept**, high |
| B3 | `clickhouse-unauth` | 9000 | the user `default` with an empty password | leave out |
| B4 | `ftp-anonymous-login` | 21 | the user `anonymous` with the password `anonymous` | leave out |

The line drawn: B1 and B2 send no password and only see whether the service asks for one. B3 and B4 send one, even if
it is empty or publicly known, so they are a sign-in. PostgreSQL may write B1 to its log as a connection that failed.
A database open to anybody is among the most serious things a scan can find, which is why B1 is worth the exception.

## What was left out, and why

The release holds 294 network templates and 137 that are scripts for other protocols.

| Group | How many | Why it is left out |
|---|---|---|
| `network/cves` | 67 | 30 only compare a version, which is skipped for now. Most of the others carry an attack: they run a command, write a file or crash the service |
| `network/detection` | 158, less A4 | they name a product. That is no weakness, and the port check already names the usual ones |
| `network/c2`, `network/jarm`, `network/honeypot`, `network/backdoor` | 35 | they look for malware, attackers' servers, traps and one infected router model |
| `javascript/cves` | 46 | known vulnerabilities, for the same reasons |
| Guessing passwords and user names | `network/default-login/ftp-weak-credentials`, `javascript/default-logins`, `psql-user-enum`, `smtp-user-enum` and others | never done by a scan |
| Already covered | `exposed-redis`, `exposed-dockerd`, `memcached-stats`, `CVE-2001-1473` | the port check asks these services already, or reads the same from the greeting |
| UDP | `javascript/udp`, `openclaw-exposure` | the proxy asks TCP only |

Three that look useful and are not on the list:

- **`open-socks-proxy`** makes the target connect to an address on the internet. Nothing of a scan may do that.
- **`apache-rocketmq-broker-unauth`** matches words that any answer of the broker holds, so it does not show that the
  service is open to anybody.
- **`CVE-2020-1938` (Ghostcat, Tomcat)** is a real attack that reads a file of the application. It could be offered
  later, for disposable targets, as a change that a person approves.

## How this was read

- Release `v10.5.4` of nuclei-templates, the one in the nuclei image, checked against the same checksum. Read as text.
  **No template was run, and no check of this list was tried against a real service yet.**
- Read in full: every template on this list, and all of `network/exposures` and `network/misconfig`. The known
  vulnerabilities in `network/cves` were sorted by their headers and the start of what they send, and the other groups
  mostly by their names.
- What this list says of newer ZooKeeper and Kafka versions, of debug ports and of PostgreSQL's log is known of those
  products and was not tested here.

When the list is accepted, each check gets a planted service that is open and a safe twin that is not, as the open
ports check has, and is proven on both before it is in a scan.

## The files that were reviewed

| # | File | SHA-256 |
|---|---|---|
| A1 | `network/misconfig/mongodb-unauth.yaml` | `c3edbc6802d3631203bfc454a529e9f955c08daf35e2d1f48f587aef31251044` |
| A2 | `network/exposures/exposed-zookeeper.yaml` | `9909c559d6b33a0861e9979a2dab2787b5e55c19df5f69c12b17f66811cc086d` |
| A3 | `network/enumeration/kafka-topics-list.yaml` | `55fe34059a57227d25ac7048d4945e9b68e93448381fb1ae5407cca734955f4b` |
| A4 | `network/detection/jdwp-detect.yaml` | `1ae4c9a0eb4abf0af7e6c27cae39b60f8ef9a52a2cb3fed6cc7dbee213396d47` |
| A5 | `javascript/enumeration/rsync/rsync-list-modules.yaml` | `fed7078b126f7fc04b52f1b75b5f2a90518eed58cdeb9db39c3ee24d80c4f84a` |
| A6 | `network/misconfig/clamav-unauth.yaml` | `5b3e024c3bc6f1a56fdd9cd6551a137850c5f8ea4e04e253d7ac723bdc133458` |
| A7 | `network/enumeration/beanstalk-service.yaml` | `bf07c6cd9d3a1d44079e93b8741b1b443c58f9c36b7000fb1816bfcc497711d9` |
| A8 | `network/misconfig/apache-dubbo-unauth.yaml` | `d1c8820d1c2ee1be20cb9b79bb19dc639d5e26f4cf1302e5b1b9a3883648b568` |
| A9 | `network/exposures/checkmk-info-disclosure.yaml` | `6a63f920c9c824be856c4fe91e55c04b442495da62cd4c349fe1e2ad3c4e87a3` |
| A10 | `network/misconfig/erlang-daemon.yaml` | `b52873a84850388a24f5763f698302d717d64de08f819f8fac55eb69403699ce` |
| A11 | `network/enumeration/smtp/smtp-commands-enum.yaml` | `74efbc62bdb60bfda9df154ddba02ea8fb3815f7becee25adcfc0a8b44646429` |
| B1 | `network/misconfig/unauth-psql.yaml` | `5ff2acb6bde173bc678dec0fa5aab996771f530efd42f8e2d12e2fc446659d02` |
| B2 | `javascript/misconfiguration/mqtt-uauth-broker.yaml` | `fd94658dd0bcd3854a30b478a2af7fe4f808990d64c4339ebc10d7eabc8d9761` |
| B3 | `network/misconfig/clickhouse-unauth.yaml` | `15d193b420245d3049409b00a089e8ec0a5bf3baaff22b79a0c5db82490f0a1c` |
| B4 | `network/default-login/ftp-anonymous-login.yaml` | `dbeb276a5c3b911bb474c2da1b33e938c42708f424bf6b4969c1d68373977f6f` |

## What building it changed

The questions and how each answer is read are in `scanner-images/egress-proxy/hellos.ts`. They were tried against the
real products, open and safe, except Dubbo and Checkmk, which are stand-ins that answer as the template expects.

- **A4, the Java debugger:** a JVM (Java 21) hangs up about 200 ms after the connection opens, so the question is sent
  at once and not after waiting for a greeting. One zero byte follows it, the start of a command that is never
  finished, because a service that repeats whatever it is sent would otherwise look the same. The program kept
  running, wrote one line to its log and listened again.
- **A3, Kafka:** the question is written in a newer version of the protocol (version 4, Kafka 0.11 and later) than
  the template's, and forbids that asking makes a topic. It was answered by Kafka 4.1. It is a finding only when at
  least one topic is named.
- **A2, ZooKeeper:** 3.9 refuses `envi` as expected, and is then an open port that is named for certain.
- **A9, Checkmk:** the agent reports unasked, so mostly nothing is sent. No line of the report but its first is kept.
- **B1, PostgreSQL:** the connection names itself `qaphela`, so that whoever reads the log knows where it came from.
- **Kept out of every finding:** what the answers hold beyond one line, such as the settings ZooKeeper shows.
