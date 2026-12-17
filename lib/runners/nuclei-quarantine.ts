/**
 * Nuclei templates that are kept and not run: each sends only GET requests, and each writes or
 * deletes something on a target that has the flaw (ROADMAP, 3F). They were read as text to establish that, and never run for it.
 *
 * Nothing is taken out of the image. The template, its id and its metadata stay as they are, so that a
 * person can review it. An entry is a hold and not a decision: `reviewed` stays null until somebody has put
 * the template in a class. Taking an entry out of this list is not how one is approved. A person decides it with
 * `npm run nuclei:review -- decide`, never as read-only. Then it can run in the controlled change step only
 * (lib/scan/tools/change-templates.ts), and it stays in this list, which keeps it out of every other run.
 *
 * Why it is a list of its own: nuclei-left-out.ts is generated, and holds what the guard refuses. The guard
 * goes by the words of an address, and sees nothing in these.
 */
export interface QuarantinedTemplate {
  id: string;
  /** In the image. */
  path: string;
  /** Of the file in the image, byte for byte. Another hash is another template, and has to be read again. */
  sha256: string;
  /** Would Standard have run it? Deep would have run all of them. CVE-2026-39808 is in the list file of Standard, but its tag `intrusive` kept it out. */
  standard: boolean;
  /** What its requests do on a target that has the flaw. */
  observed: string;
  /** Why it is held, and what a reviewer has to settle. */
  reason: string;
  reviewed: null;
}

/** The image whose templates were read. A new image needs a new look: a unit test fails until this fits. */
export const QUARANTINED_FOR = "qaphela/nuclei:3.11.1-t10.5.4-r2";

const HTTP = "/opt/nuclei-templates/http";

export const NUCLEI_QUARANTINED: readonly QuarantinedTemplate[] = [
  {
    id: "CVE-2019-7256",
    path: `${HTTP}/cves/2019/CVE-2019-7256.yaml`,
    sha256: "a57ff82588bb2fd163e3a25104970403ddf8c0f448738553dae8414de325d7b3",
    standard: true,
    observed: "Copies /etc/passwd into a text file with a random name that the web server hands out, then fetches it. It does not remove the file.",
    reason: "It publishes the target's account list to anybody who finds the file, and leaves it there. That is exposure of sensitive data, and not a harmless test file.",
    reviewed: null,
  },
  {
    id: "CVE-2023-26802",
    path: `${HTTP}/cves/2023/CVE-2023-26802.yaml`,
    sha256: "3892b30aa4ff45fa07595b184ee9f9eab463e8b89657da48cba8f4cdf4aadd27",
    standard: false,
    observed: "Writes the listing of a program folder into an .html file in the web folder, then fetches it. It does not remove the file.",
    reason: "It leaves a public file that names the programs of the device. The name has only four random letters, so it could overwrite a file that is there.",
    reviewed: null,
  },
  {
    id: "CVE-2026-4631",
    path: `${HTTP}/cves/2026/CVE-2026-4631.yaml`,
    sha256: "bcd43c138d5694bf44dbbce797d6106e3ed3b1f98509ab0cbaf87a60628049b3",
    standard: false,
    observed: "Runs a command through an option of the SSH client that writes the CVE number into a text file in Cockpit's static folder, then fetches it. It does not remove the file.",
    reason: "It leaves a file in the folder of an installed program. The text in it is harmless.",
    reviewed: null,
  },
  {
    id: "hiboss-rce",
    path: `${HTTP}/vulnerabilities/other/hiboss-rce.yaml`,
    sha256: "72894ecb7c9488964c395936d3bd701adeb3e887cc17f69387dd58dcbc05ce0c",
    standard: false,
    observed: "Copies /etc/passwd into a text file with a random name in the web folder, then fetches it. It does not remove the file.",
    reason: "As CVE-2019-7256: it publishes the target's account list and leaves it there.",
    reviewed: null,
  },
  {
    id: "sslvpn-client-rce",
    path: `${HTTP}/vulnerabilities/other/sslvpn-client-rce.yaml`,
    sha256: "e646e29955e67e6ad01311dd4b1e364f57fac1ebea590a9e0b3639e5d839ed96",
    standard: false,
    observed: "Writes the output of the command id into a text file in the web folder of the VPN, then fetches it. It does not remove the file.",
    reason: "It leaves a public file that names the account the server runs as, on a device that guards a network.",
    reviewed: null,
  },
  {
    id: "ruijie-nmc-sync-rce",
    path: `${HTTP}/vulnerabilities/ruijie/ruijie-nmc-sync-rce.yaml`,
    sha256: "26ebb6784c3bb6fa780f972ce43710a207ff5cbec439b38a656a9c774fd3ca7e",
    standard: false,
    observed: "Writes a random checksum into a text file in a folder of the web interface, fetches it, and sends a third request that deletes it with rm.",
    reason: "It writes and deletes. Nothing looks whether the delete worked, and a scan that stops after the first request leaves the file.",
    reviewed: null,
  },
  {
    id: "CVE-2019-5127",
    path: `${HTTP}/cves/2019/CVE-2019-5127.yaml`,
    sha256: "c1c63554cd25fb512da8d44ca51d418dd3998a85d46155376b3c8f0471e8e288",
    standard: false,
    observed: "Writes the output of the command id into a text file in a web folder, by three addresses in turn, then fetches it. It does not remove the file.",
    reason: "It leaves a public file that names the account the server runs as.",
    reviewed: null,
  },
  {
    id: "CVE-2020-13167",
    path: `${HTTP}/cves/2020/CVE-2020-13167.yaml`,
    sha256: "d43c407eb5c1441ca83341e920b5890d9308b3f0c2f73d5910cbf938ab2c5412",
    standard: false,
    observed: "Writes a random text into a file called out in the folder of the administration pages, then fetches it. It does not remove the file.",
    reason: "The name is fixed, so a file of that name is overwritten. The text in it is harmless.",
    reviewed: null,
  },
  {
    id: "CVE-2020-15568",
    path: `${HTTP}/cves/2020/CVE-2020-15568.yaml`,
    sha256: "568eae739ef58bc2b3f5ee1127a88464301912fb2931042596365c688170378d",
    standard: false,
    observed: "Copies /etc/passwd into a text file with a random name in a web folder, then fetches it. It does not remove the file.",
    reason: "As CVE-2019-7256: it publishes the target's account list and leaves it there.",
    reviewed: null,
  },
  {
    id: "CVE-2021-23394",
    path: `${HTTP}/cves/2021/CVE-2021-23394.yaml`,
    sha256: "04404f0dfc1a407cb84edc9b9ab4214f8d7ddc6e9dc31ef229d57abc7a9e3aad",
    standard: false,
    observed: "Makes a .phar file through the file manager, puts PHP code into it that prints a checksum, then opens it so that it runs. It does not remove the file.",
    reason: "It leaves a program on the server that anybody can open. What the program prints is harmless.",
    reviewed: null,
  },
  {
    id: "CVE-2021-34427",
    path: `${HTTP}/cves/2021/CVE-2021-34427.yaml`,
    sha256: "66ce05e268463d304468fb99abcca1b42f67362a3353538e304959b9e50cf066",
    standard: false,
    observed: "Has the report viewer save a report as a .jsp file with code in it that prints a random text, then opens it so that it runs. It does not remove the file.",
    reason: "It leaves a program on the server that anybody can open. What the program prints is harmless.",
    reviewed: null,
  },
  {
    id: "CVE-2022-25082",
    path: `${HTTP}/cves/2022/CVE-2022-25082.yaml`,
    sha256: "901d4868cd167566d8ce5b0c533b5e8778c8f5f5828c044efb9741564ffd2699",
    standard: false,
    observed: "Writes the listing of the program folder of a router into a file with a random name in the web folder, then fetches it. It does not remove the file.",
    reason: "It leaves a public file that names the programs of a device that guards a network.",
    reviewed: null,
  },
  {
    id: "CVE-2024-7120",
    path: `${HTTP}/cves/2024/CVE-2024-7120.yaml`,
    sha256: "448379fb614c4b20517f0038fc14ce8768a1e9a3d8528e005a6df14a6a8b8360",
    standard: false,
    observed: "Writes a random text into /www/tmp/info.html, then fetches it. It does not remove the file.",
    reason: "The name is fixed, so a file of that name is overwritten. The text in it is harmless.",
    reviewed: null,
  },
  {
    id: "CVE-2024-11238",
    path: `${HTTP}/cves/2024/CVE-2024-11238.yaml`,
    sha256: "23df6658522357a56e6993508133c1143a3b72ba87fc4e819100bec790f774ee",
    standard: false,
    observed: "Finds the folder of the site's icon, asks the server to delete that folder, and looks whether the icon is gone.",
    reason: "Its proof is the damage: a folder of the site is deleted, and nothing can put it back.",
    reviewed: null,
  },
  {
    id: "CVE-2025-52970",
    path: `${HTTP}/cves/2025/CVE-2025-52970.yaml`,
    sha256: "6907696b1b0c340b9c8eda47a2eca0cc23430069c578042275525e20f492432e",
    standard: false,
    observed: "Drops a database table with a random name of two letters and makes it again, writes a script into the web folder that runs whatever command the User-Agent header holds, writes a Python file that makes the script executable, and runs the command id through it.",
    reason: "It opens a shell to anybody who finds the address and leaves it there, and it can drop a table that was in use.",
    reviewed: null,
  },
  {
    id: "CVE-2026-13001",
    path: `${HTTP}/cves/2026/CVE-2026-13001.yaml`,
    sha256: "27beea89730205f60e7731bb134af0079259e00c9b028ddf99278742d154a434",
    standard: false,
    observed: "Has a WordPress plugin fetch a picture from the target itself and keep it in its cache as a .txt file, then fetches that file. It does not remove the file.",
    reason: "It leaves a file in the cache of the plugin. The content is a picture that comes with the plugin.",
    reviewed: null,
  },
  {
    id: "CVE-2026-39808",
    path: `${HTTP}/cves/2026/CVE-2026-39808.yaml`,
    sha256: "32d3b5cceda8a3b183b8705592b4d9b1bc5159d9c2e760605daaccac656cdc94",
    standard: false,
    observed: "Writes a random text into a text file in the web folder of a FortiSandbox, then fetches it. It does not remove the file.",
    reason: "It leaves a file on a security device. The text in it is harmless.",
    reviewed: null,
  },
  {
    id: "raisecom-rce",
    path: `${HTTP}/vulnerabilities/other/raisecom-rce.yaml`,
    sha256: "5a4f1f814a8c72a201d71932135b99213c2ac6ae868a6dc7ad7b4c09c8f892d8",
    standard: false,
    observed: "Looks whether the front page is that of the product, writes a random text into a text file in /www/tmp, then fetches it. It does not remove the file.",
    reason: "It leaves a file on a device that guards a network. The text in it is harmless.",
    reviewed: null,
  },
  {
    id: "topsec-topacm-rce",
    path: `${HTTP}/vulnerabilities/topsec/topsec-topacm-rce.yaml`,
    sha256: "50d7a906ea93d10e5744861732efc39c1a8b3d62aca89e9f776e3a1834967dfd",
    standard: false,
    observed: "Writes a random text into config_application.txt in the web folder, then fetches it. It does not remove the file.",
    reason: "The name is fixed and sounds like a file of the product, so a real one could be overwritten.",
    reviewed: null,
  },
  {
    id: "weaver-group-xml-sqli",
    path: `${HTTP}/vulnerabilities/weaver/weaver-group-xml-sqli.yaml`,
    sha256: "b624798d0c279f6a99f0d951d7b4b1b2f1bb3366253fecb9e809b457f1b6c7a0",
    standard: false,
    observed: "Has the database write a PHP file into the web folder, then opens it. The file prints a checksum and deletes itself.",
    reason: "It removes itself only when it runs. Where PHP does not run there, or the second request is lost, the file stays.",
    reviewed: null,
  },
];

/** The ones that this profile would have run. */
export const quarantined = (intrusive: boolean) => NUCLEI_QUARANTINED.filter((one) => intrusive || one.standard);
