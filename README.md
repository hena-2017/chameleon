# Chameleon

An early prototype of a security tool that changes its shape and hides. It is **not** ready to protect real systems.

## What it does
- **Shield:** a demo HTTPS server (this computer only) whose secret page addresses change every 60 seconds and when probed. Strangers get decoy answers.
- **Code check:** looks for common weaknesses in Python files and fixes a few safe ones.
- **Leak scan:** looks for passwords, keys and card numbers in code and account exports.

## Requirements
Python 3.9 or newer and OpenSSL. Bandit is optional (`pip install bandit`).

## Test it
Please use fake data only.

1. Choose **Code > Download ZIP** on this page and unzip it.
2. In that folder, run `python chameleon.py test` (`python3` on Mac and Linux).
3. Report problems under **Issues**, without posting any passwords or keys.

You need Python 3.9+ and OpenSSL.

## All commands
    python chameleon.py test                  # shield self-test
    python chameleon.py score                 # practice weakness samples
    python chameleon.py app.py [--fix]        # check an app, start the shield if clean
    python chameleon.py leaks FOLDER [--fix]  # scan exports and code

## Limits
- It does not protect your app's own pages; the shield serves built-in demo pages.
- The checks are simple rules. They miss things and raise false alarms.
- The sample scores were measured on examples written alongside the rules.

## Testing and feedback
Use fake data only. Report problems under **Issues**. Never post passwords, keys or account exports.

## Author
Henok Asefa
