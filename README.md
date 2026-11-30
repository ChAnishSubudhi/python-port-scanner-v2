
# Python Port Scanner v2.0

A multithreaded TCP port scanner developed using Python.
Designed for learning network security and authorized
network reconnaissance.

## Features

- Custom target IP or hostname
- Custom port range scanning
- Multithreaded scanning
- Common service identification
- TXT scan report generation
- CSV scan report generation
- Input validation and error handling

## Technologies Used

- Python 3
- Socket Programming
- TCP/IP Networking
- ThreadPoolExecutor
- CSV Module

## Project Structure

python-port-scanner-v2/
├── scanner.py
├── README.md
├── requirements.txt
├── .gitignore
└── reports/

## Installation

Clone the repository:

git clone https://github.com/ChAnishSubudhi/python-port-scanner-v2.git

Navigate into the folder:

cd python-port-scanner-v2

## Usage

Scan localhost ports 1 to 100:

python3 scanner.py 127.0.0.1 --start 1 --end 100

Scan a different authorized port range:

python3 scanner.py 127.0.0.1 --start 1 --end 1024

## Reports

Scan reports are automatically saved in the reports folder
in TXT and CSV formats.

## Disclaimer

This tool is developed for educational purposes.
Scan only localhost or systems for which you have
explicit authorization.

## Author

CH ANISH SUBUDHI

GitHub: https://github.com/ChAnishSubudhi

