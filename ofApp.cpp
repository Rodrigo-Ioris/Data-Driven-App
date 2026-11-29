#include "ofApp.h"
#include <cctype>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>

// Encode query text for use in a URL.
static string urlEncode(const string & value) {
	std::ostringstream encoded;
	encoded << std::uppercase << std::hex;
	for (unsigned char c : value) {
		if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			encoded << c;
		} else {
			encoded << '%' << std::setw(2) << std::setfill('0') << (int)c;
		}
	}
	return encoded.str();
}

//--------------------------------------------------------------
void ofApp::setup() {
	ofSetWindowTitle("Vulnerability Scanner");
	ofSetWindowShape(1024, 1000);
	ofBackground(30, 35, 45);

	// Load Shodan API Key
	string filePath = ofToDataPath("shodan_api_key.txt", true);
	ofBuffer buffer = ofBufferFromFile(filePath);

	if (buffer.size() > 0) {
		shodanApiKey = ofTrim(buffer.getText());
		ofLogNotice() << "Shodan API Key loaded successfully.";

		checkShodanCredits();
	}

	else {
		ofLogError() << "Shodan API Key file not found or empty.";
	}

	loadScanHistory();
}

//--------------------------------------------------------------
void ofApp::update() {
}

//--------------------------------------------------------------

void ofApp::draw() {
	ofBackground(13, 20, 35);

	ofSetColor(20, 32, 53);
	ofDrawRectangle(0, 0, 1024, 120);
	ofSetColor(60, 160, 255);
	ofDrawRectangle(35, 35, 5, 55);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString("VULNERABILITY SCANNER", 55, 55);
	ofSetColor(150, 175, 205);
	ofDrawBitmapString("CYBERSECURITY ANALYSIS TOOL", 55, 82);

	ofSetColor(50, 210, 140);
	ofDrawCircle(850, 55, 5);
	ofSetColor(200, 220, 235);
	ofDrawBitmapString("SYSTEM READY", 865, 60);

	// IP scan input
	ofSetColor(20, 32, 53);
	ofDrawRectangle(35, 140, 954, 150);
	ofSetColor(150, 175, 205);
	ofDrawBitmapString("TARGET IP ADDRESS", 50, 160);
	ofSetColor(35, 49, 72);
	ofDrawRectangle(40, 170, 742, 40);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(ipAddress.empty() ? "Enter IP address..." : ipAddress, 52, 195);
	ofSetColor(0, 120, 215);
	ofDrawRectangle(812, 170, 177, 40);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString("SCAN IP", 872, 195);

	// Country field
	ofSetColor(150, 175, 205);
	ofDrawBitmapString("COUNTRY (2-LETTER CODE)", 50, 228);
	ofSetColor(35, 49, 72);
	ofDrawRectangle(40, 238, 280, 40);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(country.empty() ? "e.g. GB" : country, 52, 263);

	// Product field
	ofSetColor(150, 175, 205);
	ofDrawBitmapString("PRODUCT", 340, 228);
	ofSetColor(35, 49, 72);
	ofDrawRectangle(330, 238, 452, 40);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(product.empty() ? "e.g. nginx" : product, 342, 263);
	ofSetColor(0, 145, 120);
	ofDrawRectangle(812, 238, 177, 40);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString("SEARCH", 872, 263);

	// Results panel
	ofSetColor(20, 32, 53);
	ofDrawRectangle(35, 300, 954, 650);
	ofSetColor(60, 160, 255);
	ofDrawRectangle(35, 300, 954, 4);

	ofSetColor(50, 210, 140);
	if (searchCompleted)
		ofDrawBitmapString("SHODAN SEARCH COMPLETED", 720, 335);
	else if (scanCompleted)
		ofDrawBitmapString("IP SCAN COMPLETED", 760, 335);
	else {
		ofSetColor(150, 175, 205);
		ofDrawBitmapString("WAITING FOR SCAN", 760, 335);
	}

	// Summary cards
	ofSetColor(35, 49, 72);
	ofDrawRectangle(53, 360, 216, 85);
	ofSetColor(80, 180, 255);
	ofDrawBitmapString("OPEN PORTS", 68, 385);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(ofToString(totalOpenPorts), 68, 425);

	ofSetColor(35, 49, 72);
	ofDrawRectangle(287, 360, 216, 85);
	ofSetColor(255, 170, 80);
	ofDrawBitmapString("VULNERABILITIES", 302, 385);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(ofToString(totalVulnerabilities), 302, 425);

	ofSetColor(35, 49, 72);
	ofDrawRectangle(521, 360, 216, 85);
	ofSetColor(80, 180, 255);
	ofDrawBitmapString("HOSTNAMES", 536, 385);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(ofToString(totalHostnames), 536, 425);

	ofSetColor(35, 49, 72);
	ofDrawRectangle(755, 360, 216, 85);
	ofSetColor(50, 210, 140);
	ofDrawBitmapString("HOSTS FOUND", 770, 385);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString(ofToString(totalShodanHosts), 770, 425);

	ofSetColor(35, 49, 72);
	ofDrawRectangle(53, 485, 918, 45);
	ofSetColor(255, 255, 255);
	ofDrawBitmapString("SECURITY STATUS:", 68, 505);
	if (searchCompleted) {
		ofSetColor(50, 210, 140);
		ofDrawBitmapString("Host count only; vulnerability details require individual IP scans.", 250, 505);
	} else if (scanCompleted && totalVulnerabilities > 0) {
		ofSetColor(255, 100, 100);
		ofDrawBitmapString("WARNING: Known vulnerabilities listed.", 250, 505);
	} else if (scanCompleted) {
		ofSetColor(50, 210, 140);
		ofDrawBitmapString("No vulnerabilities listed by Shodan InternetDB.", 250, 505);
	} else {
		ofSetColor(255, 180, 80);
		ofDrawBitmapString("Scan not completed.", 250, 505);
	}

	ofSetColor(215, 225, 240);
	int visibleLines = 22;
	for (int i = resultsScroll;
		i < static_cast<int>(scanResults.size()) && i < resultsScroll + visibleLines;
		i++) {
		ofDrawBitmapString(scanResults[i], 55, 550 + ((i - resultsScroll) * 15));
	}

	int totalLines = static_cast<int>(scanResults.size());
	int scrollbarX = 590, scrollbarY = 550, scrollbarHeight = 375, scrollbarWidth = 6;
	ofSetColor(35, 49, 72);
	ofDrawRectangle(scrollbarX, scrollbarY, scrollbarWidth, scrollbarHeight);
	float thumbHeight = scrollbarHeight;
	if (totalLines > visibleLines)
		thumbHeight = scrollbarHeight * (static_cast<float>(visibleLines) / totalLines);
	if (thumbHeight < 30) thumbHeight = 30;
	int maxScroll = totalLines - visibleLines;
	float thumbPosition = 0;
	if (maxScroll > 0)
		thumbPosition = (static_cast<float>(resultsScroll) / maxScroll) * (scrollbarHeight - thumbHeight);
	ofSetColor(0, 150, 255);
	ofDrawRectangle(scrollbarX, scrollbarY + thumbPosition, scrollbarWidth, thumbHeight);

	// Scan history
	ofSetColor(35, 49, 72);
	ofDrawRectangle(620, 560, 351, 250);
	ofSetColor(80, 180, 255);
	ofDrawBitmapString("SCAN HISTORY", 635, 585);
	ofSetColor(215, 225, 240);
	// Format history entries so long search records stay inside the panel.
	vector<string> historyDisplayLines;
	int historyStart = scanHistory.size() > 8
		? static_cast<int>(scanHistory.size()) - 8
		: 0;

	for (int i = historyStart; i < static_cast<int>(scanHistory.size()); i++) {
		const string & entry = scanHistory[i];

		if (entry.rfind("SEARCH: ", 0) == 0) {
			size_t separator = entry.find(" | HOSTS: ");
			string searchPart = separator == string::npos
				? entry
				: entry.substr(0, separator);
			string hostsPart = separator == string::npos
				? ""
				: entry.substr(separator + 3);

			// Keep the product label compact; show the host count on its own line.
			if (searchPart.length() > 34)
				searchPart = searchPart.substr(0, 31) + "...";

			historyDisplayLines.push_back(searchPart);
			if (!hostsPart.empty())
				historyDisplayLines.push_back(hostsPart);
		} else {
			string displayEntry = entry;
			if (displayEntry.length() > 36)
				displayEntry = displayEntry.substr(0, 33) + "...";
			historyDisplayLines.push_back(displayEntry);
		}
	}

	// Display the most recent lines that fit comfortably in the history panel.
	int firstVisibleLine = historyDisplayLines.size() > 8
		? static_cast<int>(historyDisplayLines.size()) - 8
		: 0;
	int lineNumber = 0;
	for (int i = firstVisibleLine; i < static_cast<int>(historyDisplayLines.size()); i++) {
		ofDrawBitmapString(historyDisplayLines[i], 635, 615 + (lineNumber++ * 22));
	}

	if (scanHistory.empty())
		ofDrawBitmapString("No scan history available.", 635, 615);
}

//--------------------------------------------------------------
void ofApp::keyPressed(int key) {
	string * activeField = nullptr;
	if (inputActive)
		activeField = &ipAddress;
	else if (countryInputActive)
		activeField = &country;
	else if (productInputActive)
		activeField = &product;
	if (activeField == nullptr) return;

	if (key == OF_KEY_BACKSPACE) {
		if (!activeField->empty()) activeField->pop_back();
	} else if (key == OF_KEY_RETURN) {
		inputActive = countryInputActive = productInputActive = false;
	} else if (key >= 32 && key <= 126 && activeField->size() < 100) {
		*activeField += static_cast<char>(key);
	}
}

//--------------------------------------------------------------
void ofApp::keyReleased(int key) {
}

//--------------------------------------------------------------
void ofApp::mouseMoved(int x, int y) {
}
//--------------------------------------------------------------
void ofApp::mouseScrolled(int x, int y, float scrollX, float scrollY) {

	if (x >= 30 && x <= 940 && y >= 540 && y <= 940) {

		resultsScroll -= static_cast<int>(scrollY);

		if (resultsScroll < 0) {
			resultsScroll = 0;
		}

		int maxScroll = static_cast<int>(scanResults.size()) - 22;

		if (maxScroll < 0) {
			maxScroll = 0;
		}

		if (resultsScroll > maxScroll) {
			resultsScroll = maxScroll;
		}
	}
}

//--------------------------------------------------------------
void ofApp::mouseDragged(int x, int y, int button) {
}

//--------------------------------------------------------------
void ofApp::mousePressed(int x, int y, int button) {
	inputActive = countryInputActive = productInputActive = false;

	if (x >= 40 && x <= 782 && y >= 170 && y <= 210) {
		inputActive = true;
	} else if (x >= 40 && x <= 320 && y >= 238 && y <= 278) {
		countryInputActive = true;
	} else if (x >= 330 && x <= 782 && y >= 238 && y <= 278) {
		productInputActive = true;
	} else if (x >= 812 && x <= 989 && y >= 170 && y <= 210) {
		if (!ipAddress.empty()) startScan();
	} else if (x >= 812 && x <= 989 && y >= 238 && y <= 278) {
		searchShodanByCountryProduct();
	}
}

//--------------------------------------------------------------
void ofApp::mouseReleased(int x, int y, int button) {
}

//--------------------------------------------------------------
void ofApp::mouseEntered(int x, int y) {
}

//--------------------------------------------------------------
void ofApp::mouseExited(int x, int y) {
}

//--------------------------------------------------------------
void ofApp::windowResized(int w, int h) {
}

//--------------------------------------------------------------
void ofApp::gotMessage(ofMessage msg) {
}

//--------------------------------------------------------------
void ofApp::dragEvent(ofDragInfo dragInfo) {
}

void ofApp::startScan() {

	scanResults.clear();
	resultsScroll = 0;
	searchCompleted = false;
	totalShodanHosts = 0;
	totalOpenPorts = 0;
	totalVulnerabilities = 0;
	totalHostnames = 0;
	totalAPIs = 0;

	if (!isValidIP(ipAddress)) {
		scanResults.push_back("ERROR: Invalid IP address.");
		scanResults.push_back("Please enter a valid IPv4 address.");
		scanCompleted = false;
		return;
	}

	scanResults.push_back("Connecting to Shodan InternetDB...");
	scanResults.push_back("Target IP: " + ipAddress);

	string url = "https://internetdb.shodan.io/" + ipAddress;

	ofHttpResponse response = ofLoadURL(url);

	if (response.status == 200) {

		scanResults.push_back("API connection: SUCCESS");

		// Convert the API response into JSON
		ofJson json = ofJson::parse(response.data.getText());
		totalAPIs++;

		if (json.contains("ports")) {
			totalOpenPorts = static_cast<int>(json["ports"].size());
		}

		if (json.contains("vulns")) {
			totalVulnerabilities = static_cast<int>(json["vulns"].size());
		}

		if (json.contains("hostnames")) {
			totalHostnames = static_cast<int>(json["hostnames"].size());
		}

		// Display IP address
		scanResults.push_back("");
		scanResults.push_back("TARGET IP:");
		scanResults.push_back(json["ip"].get<string>());

		// Display ports
		scanResults.push_back("");
		scanResults.push_back("OPEN PORTS:");

		if (json.contains("ports") && !json["ports"].empty()) {
			for (auto port : json["ports"]) {
				scanResults.push_back(ofToString(port.get<int>()));
			}
		} else {
			scanResults.push_back("No ports listed.");
		}

		// Display hostnames
		scanResults.push_back("");
		scanResults.push_back("HOSTNAMES:");

		if (json.contains("hostnames") && !json["hostnames"].empty()) {
			for (auto hostname : json["hostnames"]) {
				scanResults.push_back(hostname.get<string>());
			}
		} else {
			scanResults.push_back("No hostnames listed.");
		}

		// Display vulnerabilities
		scanResults.push_back("");
		scanResults.push_back("VULNERABILITIES:");

		if (json.contains("vulns") && !json["vulns"].empty()) {
			for (auto vuln : json["vulns"]) {
				scanResults.push_back(vuln.get<string>());
			}
		} else {
			scanResults.push_back("No vulnerabilities listed.");
		}

		// Display tags
		scanResults.push_back("");
		scanResults.push_back("TAGS:");

		if (json.contains("tags") && !json["tags"].empty()) {
			for (auto tag : json["tags"]) {
				scanResults.push_back(tag.get<string>());
			}
		} else {
			scanResults.push_back("No tags listed.");
		}

		// Connect to IPWho.is API
		scanResults.push_back("");
		scanResults.push_back("IP INFORMATION:");

		string ipUrl = "https://ipwho.is/" + ipAddress;

		ofHttpResponse ipResponse = ofLoadURL(ipUrl);

		if (ipResponse.status == 200) {

			ofJson ipJson = ofJson::parse(ipResponse.data.getText());

			if (ipJson.contains("success") && ipJson["success"].get<bool>() == true) {
				totalAPIs++;

				scanResults.push_back("Country: " + ipJson["country"].get<string>());

				scanResults.push_back("Region: " + ipJson["region"].get<string>());

				scanResults.push_back("City: " + ipJson["city"].get<string>());

				scanResults.push_back("ISP: " + ipJson["connection"]["isp"].get<string>());

				scanResults.push_back("Organisation: " + ipJson["connection"]["org"].get<string>());

				scanResults.push_back("ASN: " + ofToString(ipJson["connection"]["asn"].get<int>()));

				scanResults.push_back("Timezone: " + ipJson["timezone"]["id"].get<string>());
			} else {
				scanResults.push_back("IP information not available.");
			}
		} else {
			scanResults.push_back("IPWho.is request failed.");
			scanResults.push_back("HTTP Status: " + ofToString(ipResponse.status));
		}

		scanCompleted = true;
		// Save scan in history
		string historyEntry = "IP: " + ipAddress
			+ " | P: " + ofToString(totalOpenPorts)
			+ " | V: " + ofToString(totalVulnerabilities);

		scanHistory.push_back(historyEntry);

		saveScanHistory();
	} else {
		scanResults.push_back("API request failed.");
		scanResults.push_back("HTTP Status: " + ofToString(response.status));
		scanCompleted = false;
	}
}

void ofApp::searchShodanByCountryProduct() {
	scanResults.clear();
	resultsScroll = 0;
	scanCompleted = false;
	searchCompleted = false;
	totalShodanHosts = 0;

	string countryCode = ofToUpper(ofTrim(country));
	string productName = ofTrim(product);

	// ISO 3166-1 alpha-2 country codes.
	static const std::set<string> validCountryCodes = {
		"AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR",
		"AS", "AT", "AU", "AW", "AX", "AZ", "BA", "BB", "BD", "BE",
		"BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ",
		"BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD",
		"CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR",
		"CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
		"DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI",
		"FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
		"GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS",
		"GT", "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU",
		"ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT",
		"JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
		"KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK",
		"LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME",
		"MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ",
		"MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
		"NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU",
		"NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
		"PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS",
		"RU", "RW", "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI",
		"SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV",
		"SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK",
		"TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ", "UA",
		"UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
		"VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW"
	};

	if (validCountryCodes.find(countryCode) == validCountryCodes.end()) {
		scanResults.push_back("ERROR: Invalid or unsupported country code.");
		scanResults.push_back("Enter a valid ISO 3166-1 alpha-2 code, e.g. GB or US.");
		return;
	}
	if (productName.empty()) {
		scanResults.push_back("ERROR: Product is required.");
		scanResults.push_back("Enter a product name, e.g. nginx.");
		return;
	}
	if (shodanApiKey.empty()) {
		scanResults.push_back("ERROR: Shodan API key not found.");
		scanResults.push_back("Check bin/data/shodan_api_key.txt.");
		return;
	}

	string query = "country:" + countryCode + " product:" + productName;
	scanResults.push_back("SHODAN COUNTRY + PRODUCT SEARCH");
	scanResults.push_back("Query: " + query);
	scanResults.push_back("Connecting to Shodan Host Count API...");

	string url = "https://api.shodan.io/shodan/host/count?key=" + urlEncode(shodanApiKey) + "&query=" + urlEncode(query);
	ofHttpResponse response = ofLoadURL(url);

	if (response.status == 200) {
		try {
			ofJson json = ofJson::parse(response.data.getText());
			if (json.contains("total")) {
				totalShodanHosts = json["total"].get<int>();
				scanResults.push_back("API connection: SUCCESS");
				scanResults.push_back("Matching hosts: " + ofToString(totalShodanHosts));
				scanResults.push_back("");
				scanResults.push_back("The Host Count endpoint returns a count only.");
				scanResults.push_back("It does not return host IPs or vulnerability details.");
				searchCompleted = true;

				scanHistory.push_back("SEARCH: " + countryCode + " / " + productName + " | HOSTS: " + ofToString(totalShodanHosts));
				saveScanHistory();
			} else {
				scanResults.push_back("ERROR: Shodan response did not contain total.");
				scanResults.push_back(response.data.getText());
			}
		} catch (const std::exception & e) {
			scanResults.push_back("ERROR: Could not parse Shodan response.");
			scanResults.push_back(e.what());
		}
	} else {
		scanResults.push_back("Shodan request failed.");
		scanResults.push_back("HTTP Status: " + ofToString(response.status));
		scanResults.push_back(response.data.getText());
		scanResults.push_back("Check the API key, query syntax and account access.");
	}
}

bool ofApp::isValidIP(const string & ip) {

	vector<string> parts = ofSplitString(ip, ".");

	if (parts.size() != 4) {
		return false;
	}

	for (string part : parts) {

		if (part.empty()) {
			return false;
		}

		for (char c : part) {
			if (!isdigit(c)) {
				return false;
			}
		}

		int number = ofToInt(part);

		if (number < 0 || number > 255) {
			return false;
		}
	}

	return true;
}

void ofApp::loadScanHistory() {

	scanHistory.clear();

	string filePath = ofToDataPath("scan_history.txt", true);

	std::ifstream file(filePath);

	if (file.is_open()) {

		string line;

		while (std::getline(file, line)) {

			if (line.find(" | P: ") != string::npos || line.find(" | HOSTS: ") != string::npos) {
				scanHistory.push_back(line);
			}
		}
	}

	file.close();
}
void ofApp::saveScanHistory() {

	string filePath = ofToDataPath("scan_history.txt", true);

	std::ofstream file(filePath);

	if (file.is_open()) {

		for (int i = 0; i < scanHistory.size(); i++) {
			file << scanHistory[i] << endl;
		}
	}
	file.close();
}

void ofApp::checkShodanCredits() {

	if (shodanApiKey.empty()) {
		ofLogError() << "Shodan API Key is missing.";
		return;
	}

	string url = "https://api.shodan.io/api-info?key=" + urlEncode(shodanApiKey);

	ofHttpResponse response = ofLoadURL(url);

	if (response.status == 200) {

		ofJson json = ofJson::parse(response.data.getText());

		string plan = json["plan"].get<string>();
		int queryCredits = json["query_credits"].get<int>();
		int scanCredits = json["scan_credits"].get<int>();

		ofLogNotice() << "SHODAN ACCOUNT INFORMATION";
		ofLogNotice() << "Plan: " << plan;
		ofLogNotice() << "Query Credits: " << queryCredits;
		ofLogNotice() << "Scan Credits: " << scanCredits;

	} else {
		ofLogError() << "Failed to retrieve Shodan account information.";
		ofLogError() << "HTTP Status: " << response.status;
	}
}
