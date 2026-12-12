# Eitaa DM dashboard

Logs into one Eitaa account, scans all private chats, lets you pick recipients, sends one message.

## Install (Ubuntu, Python 3.10+)
    cd eitaa-dm
    python3 -m venv venv && . venv/bin/activate
    pip install fastapi uvicorn
    pip install git+https://github.com/Mehrab-dev/Fnc-Eitaa.git

## Run
    DASH_PASSWORD=choose-a-password uvicorn app:app --host 127.0.0.1 --port 8099
Open http://127.0.0.1:8099 (user name: anything, password: DASH_PASSWORD).
On a VPS keep it on 127.0.0.1 and use an SSH tunnel: `ssh -L 8099:127.0.0.1:8099 user@server`.
Keep it alive with pm2: `DASH_PASSWORD=... pm2 start "venv/bin/uvicorn app:app --port 8099" --name eitaa-dm`
Use ONE process only (no --workers).

## Use
1. Log in with the phone number, then the code (it arrives inside Eitaa on the account's other device).
2. Scan chats. Groups, channels and bots are skipped. You can stop and resume.
3. Search / filter, tick rows or choose first N / random N / everyone in the list.
4. Write the message ({name} = first name), set the wait between messages, Send.
   Pause, resume or stop any time. Failures and "unsure" ones are listed; "Report" downloads a CSV.

Data lives in ./data (dashboard.db, the login file account.eitaa and its key keystore.json). Keep that folder private.
