#pragma once

#include "ofMain.h"

class ofApp : public ofBaseApp {
public:
	vector<string> scanHistory;
	vector<string> scanResults;
	int resultsScroll = 0;

	string ipAddress = "";
	string country = "";
	string product = "";
	string shodanApiKey = "";

	bool inputActive = false;
	bool countryInputActive = false;
	bool productInputActive = false;

	bool scanCompleted = false;
	bool searchCompleted = false;

	int totalOpenPorts = 0;
	int totalVulnerabilities = 0;
	int totalHostnames = 0;
	int totalAPIs = 0;
	int totalShodanHosts = 0;

	void setup();
	void update();
	void draw();

	void keyPressed(int key);
	void keyReleased(int key);
	void mouseMoved(int x, int y);
	void mouseScrolled(int x, int y, float scrollX, float scrollY);
	void mouseDragged(int x, int y, int button);
	void mousePressed(int x, int y, int button);
	void mouseReleased(int x, int y, int button);
	void mouseEntered(int x, int y);
	void mouseExited(int x, int y);
	void windowResized(int w, int h);
	void dragEvent(ofDragInfo dragInfo);
	void gotMessage(ofMessage msg);

	void startScan();
	void searchShodanByCountryProduct();
	bool isValidIP(const string & ip);

	void loadScanHistory();
	void saveScanHistory();
	void checkShodanCredits();
};
