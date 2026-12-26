# rf-siem

[![tests](https://github.com/omerniv1/rf-siem/actions/workflows/ci.yml/badge.svg)](https://github.com/omerniv1/rf-siem/actions/workflows/ci.yml)

A small ESP32-C3 board that listens to the WiFi around it and sends what it finds to Wazuh, the same
kind of SIEM that a security team uses at work. It costs a few dollars and it never transmits an
attack, it only listens.

![Live view with a deauth burst and movement](docs/live-view.png)

The picture shows simulated data, not a real home (my own network data was redacted here, for obvious reasons..).

This is the next step after my [3D WiFi signal mapper](https://github.com/omerniv1/3D-RF-scanner-using-ESP32-C3).
That project measured signal strength. This one looks for things that should not be there.

## What it can see

a) Deauthentication attacks. Someone who wants to kick you off your WiFi sends a burst of fake
disconnect frames. The board counts them and Wazuh raises an alert.

b) Fake access points. If your network name shows up from an access point that is not yours, or
without encryption, you get an alert.

c) Unknown devices. The bridge learns your devices for a week. After that, a device that it has never
seen and that uses your WiFi raises an alert. A device that only tries, for example with a wrong
password, gets a lower one.

d) Movement. WiFi signals change when a person moves through the room. The board can measure that with
no camera and no microphone. If something moves while none of the known phones are home, Wazuh raises an alert.
How movement sensing works in short ->
Your router sends WiFi signals that bounce off the walls and furniture before they hit the board. The board needs that second device—it only listens, it never sends out radar. When the board starts, it listens for half a minute while the room is still and saves what the empty room looks like. When a person walks through the room, they change the way those waves bounce. The board sees that the signal no longer matches the quiet room and logs movement. If none of your known phones are home when that happens, Wazuh raises an alert. You can also take this further by placing multiple ESP32 boards around the space to send out WiFi signals instead of relying on just one router. With several sources bouncing waves from different angles, you can triangulate the movement and get much more accurate readings. Since WiFi passes right through walls, this works across rooms too, not just inside one open space. 

Normal WiFi apps only read signal strength, which is too rough to see a person walking. This uses Channel State Information (CSI) from [ESPectre](https://github.com/francescopace/espectre), which reads the signal across many small frequencies instead of just one number.

There is one radio on the board, so it does either a, b and c, or d. The two jobs are two firmwares.
With two boards you get everything at the same time.

## How it works

```
ESP32-C3  ->  USB  ->  host/bridge.py  ->  events.json  ->  Wazuh agent  ->  Wazuh
                             |
                             v
                   http://127.0.0.1:8765
```

The board prints one line of JSON for each event. The bridge is a Python script on the PC. It checks
every line, drops the devices of the neighbours, shows a live page in the browser and writes the
interesting events to a file. The Wazuh agent follows that file, and the rules in
`wazuh/rf_siem_rules.xml` decide what becomes an alert.

## What you need

An ESP32-C3 Super Mini and a USB cable that carries data. Many cheap cables only charge.

A PC with Windows 10 or 11, Python 3 and Git. The PC has to be on for the alerts to work.

[Docker Desktop](https://www.docker.com/products/docker-desktop/), because Wazuh runs in it. Give it
about 4 GB of free memory and 10 GB of disk space.

[Wazuh](https://wazuh.com/) 4.14, which is the SIEM itself. It is free and open source. It has two parts:
the server, which Terraform installs for you in Docker (see below), and the agent, which is a
small Windows program that sends the events to the server.

[Terraform](https://developer.hashicorp.com/terraform/install), only if you do not have a Wazuh server yet.

A 3D printer is optional. I use [this case](https://www.printables.com/model/1726412-case-for-esp32-c3-super-mini-w-antenna-and-wall-mo),
the same one as in the signal mapper. It has room for the antenna and it can go on a wall.

## Try it without any hardware

```powershell
git clone https://github.com/omerniv1/rf-siem.git
cd rf-siem
powershell -ExecutionPolicy Bypass -File scripts\setup-board-tools.ps1 -Part python
.venv\Scripts\python.exe host\bridge.py --replay samples\demo.jsonl
```

Open http://127.0.0.1:8765 in the browser. The recording is simulated and repeats.

## Setup

### 1. The board

Plug in one board and run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -SkipWazuh
```

The script installs the Arduino tools, loads the sniffer on the board, finds your access points and
asks for your WiFi password. The password is only needed for the movement firmware. It stays on your
PC and on the board, and Git ignores the file that holds it.

Windows may say that it blocked `arduino-cli.exe`. That is Smart App Control, which stops programs that
are not signed. It happened to me in the middle of this project, after the same program had worked for a day.

### 2. The Wazuh server

Skip this step if you already run Wazuh in Docker. Open Docker Desktop and then:

```powershell
cd terraform
terraform init
terraform apply
terraform output -raw dashboard_password
cd ..
```

Terraform starts the three Wazuh containers with the rules of this project already inside. It makes new
passwords and certificates for you, and only your own PC can reach the server. The last command shows
the password for the dashboard. The user name is admin.

The file `terraform.tfstate` holds those passwords and keys. Git ignores it. Do not share it.

Terraform cannot do everything here. It does not load the firmware on the board and it does not install
the agent on Windows, so those have their own steps.

### 3. The Wazuh agent

Open PowerShell as administrator in the project folder. The agent must not be newer than the server, so the version is fixed:

```powershell
winget install --id Wazuh.WazuhAgent -e --version 4.14.10 --override "/q WAZUH_MANAGER=127.0.0.1"
Start-Service WazuhSvc
powershell -ExecutionPolicy Bypass -File scripts\install-wazuh.ps1
```

The last line tells the agent to follow the event file. It makes a backup first, and if Wazuh does not
accept the rules it puts the old ones back.

### 4. Check that it works

```powershell
powershell -ExecutionPolicy Bypass -File scripts\selftest.ps1
```

This sends made up events through the real agent and the real server, and checks that each one raises the
right alert. Nothing is sent over the air.

### 5. Start it

```powershell
.venv\Scripts\python.exe host\bridge.py
```

After a week, look at the list of devices it learned. Everything that was already on your WiFi
is on it, so make sure that you know them all:

```powershell
.venv\Scripts\python.exe host\devices.py list
```

## See the alerts in Wazuh

The pictures show made up alerts, not my home.

a) Open https://127.0.0.1 and log in. The browser warns about the certificate, because your own PC made
it (since it's a self signed cert). That is expected for this address. Wazuh checks a few things at the
start, so wait until you see the overview.

b) Open the menu at the top left, click Threat intelligence and then Threat Hunting.

![The menu with Threat Hunting](docs/wazuh-menu.png)

c) Go to the Events tab.

d) Type this in the search bar and press Enter:

```
rule.groups: rf_siem
```

Now you only see the alerts of this project. If the list is empty, make the time range next to the search
bar longer.

![The alerts of this project in the Events tab](docs/wazuh-events.png)

e) Click the icon at the start of a row to see everything about that alert. Here an unknown device
joined the WiFi. You can see which board heard it (`data.board`), the address of the device
(`data.mac`), the channel (`data.ch`) and the signal strength (`data.rssi`).

![The details of one alert](docs/wazuh-details.png)

A few more searches that I find useful.

Only the serious ones:

```
rule.groups: rf_siem and rule.level >= 8
```

Unknown devices on the WiFi:

```
rule.id: 100531
```

Movement while nobody is home:

```
rule.id: 100541
```

Everything without the self test:

```
rule.groups: rf_siem and not data.sim: true
```
The levels go up to 15. In this project 3 is normal life, 8 and 10 are worth a look, and 12 means that
someone may be attacking your WiFi.

## Movement sensing

```powershell
powershell -ExecutionPolicy Bypass -File scripts\flash.ps1 motion
```

Put the board 3 to 8 meters from the access point, with the area that you want to watch between them. Keep
the room still for the first half minute, because the board uses that time to learn what quiet looks like.

To know if someone is home, give your phones a fixed address in your router app and write the addresses
under `phones` in `host/config.json`. Without phones the alerts still come, only at a low level.

How well it works depends on the room, so measure it. Close the bridge first, because only one program
can use the board:

```powershell
.venv\Scripts\python.exe host\benchmark.py empty
.venv\Scripts\python.exe host\benchmark.py walk
.venv\Scripts\python.exe host\benchmark.py pet
```

The first one runs for 30 minutes with nobody in the room and counts the false alarms. The second one
beeps 20 times, you walk through the room each time, and it counts how many it noticed. The third one is
the same as the first, but with your pet inside. Each run adds a line to `docs/RESULTS.md`, also when the result is bad.

With several boards plugged in, choose one with `-Port COM5`. You can also give each board a name under
`boards` in the same file, by its USB serial number, and the alerts will say which room it was.

## Limitations

It hears 2.4 GHz only, because that is the only WiFi band the ESP32-C3 has. It is on one channel at a
time and visits each of the 13 channels about every 2.7 seconds, so a very short attack can be missed.
It cannot read the data frames of newer WiFi 6 devices.

Phones use a private address that can change, so your own phone may show up as unknown one day.
An address can also be faked. An unknown device alert is a clue and not a proof.

It senses movement, not who moved or where. A pet can set it off. Tell the people who live with you that it is running.

## What is tested and what is not

I would rather say it here than have you find out alone.

Tested on a real board: the first version of the sniffer ran for 10 minutes on all 13 channels without
losing a frame. The movement firmware connects, calibrates and reacts when I move my hand near the antenna.

Tested in Wazuh: every rule raises the alert it should, with simulated events. Terraform was tested from
an empty start.

Not tested yet: unknown devices with the real board, the full setup from start to finish on a new PC,
how often movement is missed or reported by mistake, and a real attack. I'm currently trying different
things and will update this repo as I go.

In the first hours the board reported one fake access point that was not there. It had heard my own
access point very weakly, with a wrong byte in the address. Now it skips damaged frames and waits until it
hears something twice. This fix compiles but has not run on the board yet.

## Tests

```powershell
.venv\Scripts\python.exe -m unittest discover tests
```

They need no board, no network and no Wazuh.

There is a second test for the Wazuh rules. It starts a temporary Wazuh in Docker, sends it 23 made up
events and checks that each one gives the right alert. GitHub runs both tests on every push, see
`.github/workflows/ci.yml`.

## Privacy

The board reads addresses and never the content of what people send. Devices on other networks are
dropped by the bridge and never saved. Your network name, addresses and password are in files that Git
ignores. Only listen to your own network, and check the law where you live.

## Built with

The movement detection is [ESPectre](https://github.com/francescopace/espectre) by Francesco Pace. The algorithm
is his work, and this project builds the path from the board to Wazuh around it. Also
[arduino-esp32](https://github.com/espressif/arduino-esp32), [pySerial](https://github.com/pyserial/pyserial),
[Wazuh](https://github.com/wazuh/wazuh) and the
[Docker provider for Terraform](https://github.com/kreuzwerker/terraform-provider-docker).

## License

GPL 3.0, see `LICENSE`. ESPectre uses the same license.
