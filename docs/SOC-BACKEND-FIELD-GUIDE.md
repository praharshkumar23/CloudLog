# What Really Happens Inside the Computer — A Beginner's SOC Guide

> Written for someone brand new. No assumed knowledge. Every term is explained the first time.
> Read it top to bottom once, and you will understand what a security analyst actually watches for.

---

## First, the big picture (read this slowly)

When you do ANYTHING on a computer — open an app, download a file, install a program — the
computer quietly writes down what happened. These written records are called **logs**.
A security analyst's whole job is reading these logs and asking: *"Is this normal, or is this an attack?"*

Here is the single most important idea in this whole guide:

> **One action by itself usually looks innocent. The danger shows up when you see what came BEFORE it and AFTER it.**

Example in plain words:
- A program called PowerShell running = **totally normal**, admins use it every day.
- But if **Microsoft Word opens PowerShell**, and then PowerShell **connects to a stranger's computer on the internet** = **that is an attack.**
- Same PowerShell. The difference is *who opened it* and *what it did next*.

So analysts never look at one line. They look at the **story**: who started it → what it did → where it connected.

---

## The 4 places the computer leaves clues

Whenever something happens, clues appear in up to four places. Remember these four words:

| Place | In plain English | Example clue |
|---|---|---|
| **Process** | A program running | "PowerShell started" |
| **File** | Something saved or changed on disk | "a new file appeared in Downloads" |
| **Registry** | Windows' big settings notebook | "a setting was added so a program runs every time you turn on the PC" |
| **Network** | Talking to another computer | "this program connected to 45.33.21.9" |

A real attack almost always touches **several** of these. That's how you catch it.

---

## A word you'll see a lot: "Event ID"

Windows gives every type of event a **number**, called an **Event ID**, so it's easy to search.
Think of it like a label. You don't need to memorize all of them — just the important ones below.

**The ones worth knowing (start with these 5):**

| Event ID | What it means | Why an analyst cares |
|---|---|---|
| **4688** | A program started | Shows the command that ran and **who started it** |
| **4624** | Someone logged in successfully | Who got in |
| **4625** | A login **failed** | Many failures in a row = someone guessing passwords |
| **7045** | A new background service was installed | Malware loves these (they run secretly at startup) |
| **1102** | The security logs were **erased** | Attackers do this to hide — always suspicious |

(There's a tool called **Sysmon** you install to get even richer logs — it adds things like
"this program connected to the internet" and "this file was created." In your lab, install it.)

---

# Now the 3 real situations you asked about

For each one: **the question → what happens step by step → how to tell good from bad.**

---

## Situation 1: "Someone ran a PowerShell command. What happens, and is it bad?"

**What PowerShell is:** a powerful tool built into Windows for running commands and scripts.
Admins use it for good. Attackers love it because it's already there and looks trusted.

**What happens behind the scenes, step by step:**
1. The command starts → Windows writes **Event ID 4688** (a program started), including the exact command and **which program opened it**.
2. If extra logging is on, Windows even saves **the full script text** (Event ID 4104) — even if the attacker tried to hide it.
3. If the command reaches out to the internet → a **network** clue appears.

**How to tell if it's BAD — look for these, and here's *why* each is bad:**

| What you see | Why it's suspicious (plain English) |
|---|---|
| The command is a long scrambled string like `-enc SQBFAFgA...` | It's **encoded** (turned into gibberish) to hide what it really does. Admins don't hide their commands. |
| It was opened by **Word, Excel, or Outlook** | A document should NEVER open PowerShell. This means a malicious file was opened. |
| It says `DownloadString('http://...')` | It's **downloading code from the internet and running it straight from memory** — nothing is saved to disk, so antivirus can't see the file. |
| Flags like `Hidden`, `Bypass`, `NoProfile` | It's trying to run **quietly** and **skip safety checks**. |

**The #1 thing to check:** *who opened PowerShell?* (its "parent"). Normal admin = fine. Word document = attack.

---

## Situation 2: "A file was downloaded. What happens, and is it bad?"

**What happens behind the scenes, step by step:**
1. Some program **connects to the internet** to fetch the file → a **network** clue.
2. The file is **saved to disk** → a "new file created" clue (Sysmon Event ID 11).
3. Windows secretly tags it "this came from the internet" (that's why you sometimes get a warning before opening downloads).
4. If someone **runs** the file → a new program starts (Event ID 4688), and its "parent" is whatever downloaded it.

**How to tell if it's BAD:**

| What you see | Why it's suspicious (plain English) |
|---|---|
| The download was done by **`certutil`, `bitsadmin`, or `mshta`** | These are built-in Windows tools meant for other jobs. Attackers abuse them to download because they look trusted. A normal person downloads with a **browser**, not these. |
| The file is saved in a temp folder and **run immediately** | Real software you install doesn't behave like this. |
| The name is tricky, like `invoice.pdf.exe` | Two extensions = hiding that it's actually a program (`.exe`), not a PDF. |
| It came from a raw number address (like `http://45.33.21.9`) or a website nobody's heard of | Trusted software comes from trusted, named websites. |

**The #1 thing to check:** *who downloaded it?* A browser = normal. `certutil`/`bitsadmin`/`mshta` = attacker using Windows against itself.

---

## Situation 3: "Software (or a service) was installed. What happens, and is it bad?"

**What a "service" is:** a program that runs **in the background, automatically, every time the computer starts** — even before anyone logs in. Attackers love these because they're invisible and persistent.

**What happens behind the scenes, step by step:**
1. A service is installed → **Event ID 7045**, plus a change in the **Registry** (the settings notebook).
2. Often a **"startup" setting is added** so the program runs on every reboot (this is called **persistence** — the attacker making sure they don't get kicked out when the PC restarts).
3. Files are placed somewhere on disk.

**How to tell if it's BAD:**

| What you see | Why it's suspicious (plain English) |
|---|---|
| The service runs a **PowerShell or cmd command** instead of a normal program | Real services point to proper installed software, not a raw command. |
| The program sits in a user folder like **AppData or Temp** | Real software installs into "Program Files," not hidden user folders. |
| A **startup setting** was added pointing to a script in AppData | This is the attacker making sure they survive a reboot. |
| The install happened **right after** a suspicious download or PowerShell command | Remember the golden rule — it's part of a chain. |

**The #1 thing to check:** *where does the installed thing live, and does it run at startup?* Protected folder + normal program = fine. Hidden folder + runs at boot = danger.

---

## The sneaky trick to remember: "Living off the Land"

Attackers prefer to use **tools already built into Windows** instead of bringing their own malware,
because built-in tools are **trusted** and don't look suspicious. These abused tools are nicknamed **LOLBins**
(Living-Off-the-Land Binaries). Just recognize these names — if you see them doing internet or
install-type things, look closer:

`powershell` · `cmd` · `certutil` · `bitsadmin` · `mshta` · `rundll32` · `regsvr32` · `wmic` · `schtasks` · `psexec`

---

## How to investigate — the simple 5-step loop

When you get an alert, don't panic. Just walk these 5 questions in order:

1. **What is it?** — What program, what user, what computer, what time?
2. **Who started it?** — Look at the **parent** program. (A shell started by Word = the whole case solved.)
3. **What did it do next?** — Did it start other programs or create files?
4. **Did it phone home?** — Any **network** connection? To where?
5. **Is it spreading?** — Is the same user or IP doing this on other computers too?

Then decide: **"Normal, because ___"** or **"Attack — here's the evidence and the technique."**

This exact loop is what CloudLog's investigation drawer does for you automatically. Now you understand
what it's doing underneath — which means you can trust it *and* catch things it misses.

---

## Quick cheat-sheet (screenshot this)

- **One event = nothing. The chain = everything.** Always check the parent and the network.
- **Encoded / hidden commands** = someone's trying not to be seen.
- **Office app → shell** = malicious document.
- **certutil / bitsadmin / mshta downloading** = attacker abusing Windows.
- **Runs at startup / new service / new Run key** = persistence (attacker staying in).
- **Logs cleared (1102)** = someone covering their tracks.
- When unsure, **say *why*** it's safe or dangerous — never just "it looks fine."
