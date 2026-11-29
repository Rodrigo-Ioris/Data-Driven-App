# Vulnerability Scanner

## Project Overview

Vulnerability Scanner is a desktop application developed in C++ using openFrameworks. It helps users check information about an IP address and search for hosts by country and product using Shodan.

The project was developed as part of the Data Driven App assessment.

## Main Features

- Scan an individual IPv4 address.
- Retrieve open ports and vulnerability information.
- Display hostnames and network information.
- Show country, region, city, ISP and organisation details.
- Search Shodan hosts by country code and product.
- Display the number of matching hosts.
- Validate IP addresses and country codes.
- Save previous searches in a local scan history.

## Technologies Used

- C++
- openFrameworks
- Visual Studio 2022
- Shodan InternetDB API
- Shodan Host Count API
- IPWho.is API

## APIs Used

**Shodan InternetDB**

Used to retrieve information about an individual IP address, including open ports, hostnames, tags and listed vulnerabilities.

https://internetdb.shodan.io/

**Shodan Host Count API**

Used to count hosts matching a country and product search.

The Hosts Found value represents the number of matching hosts. It does not represent the number of vulnerable hosts.

https://developer.shodan.io/api

**IPWho.is**

Used to retrieve IP address information, such as country, region, city, ISP and organisation.

https://ipwho.is/

## How to Use

1. Enter an IPv4 address in the Target IP Address field.
2. Click Scan IP to retrieve information about that address.
3. Enter a two-letter country code, such as GB.
4. Enter a product name, such as nginx.
5. Click Search to see the number of matching Shodan hosts.
6. Review the results and scan history.

## Project Structure

- `main.cpp` – Starts the openFrameworks application.
- `ofApp.h` – Contains the application class and declarations.
- `ofApp.cpp` – Contains the main application code and functionality.

## Limitations

The Shodan Host Count API returns the number of matching hosts but does not provide individual IP addresses or vulnerability details for this search.

Detailed vulnerability information is available through individual IP scans using Shodan InternetDB.

The results depend on the information available from the external APIs.

## Author

Developed by Rodrigo Ioris

GitHub: https://github.com/Rodrigo-Ioris
