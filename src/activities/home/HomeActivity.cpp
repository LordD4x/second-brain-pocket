#include "HomeActivity.h"

#include <Bitmap.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <esp_random.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include "activities/network/WifiSelectionActivity.h"
#include "activities/util/KeyboardEntryActivity.h"
#include <Epub.h>
#include <FsHelpers.h>
#include <GfxRenderer.h>
#include <HalDisplay.h>
#include <HalStorage.h>
#include <I18n.h>
#include <LibraryBuilder.h>
#include <LibraryIndexFile.h>
#include <Memory.h>
#include <Utf8.h>
#include <Xtc.h>

#include <algorithm>
#include <cstring>
#include <vector>

#include "CrossPointSettings.h"
#include "CrossPointState.h"
#include "HapticFeedback.h"
#include "MappedInputManager.h"
#include "OpdsServerStore.h"
#include "RecentBooksStore.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
// Encrypted application RPC. No plaintext token or agent content on the LAN.
class SecondBrainActivity final : public Activity {
  int selected = 0, agentIndex = 0, page = 0, commandIndex = 0;
  bool detail = false, agentDetail = false, showingReply = false;
  ButtonNavigator navigator;
  std::string host, token, job, status = "Configurare gateway";
  uint16_t port = 8765;
  uint32_t jobStarted = 0, lastPoll = 0;
  int connectionChoice = 0;
  static constexpr int replyFont = NOTOSANS_12_FONT_ID;
  int replyRows() const {
    const auto& m = UITheme::getInstance().getMetrics();
    const int top = m.topPadding + m.headerHeight + m.verticalSpacing;
    return std::max(1, (renderer.getScreenHeight() - top - m.buttonHintsHeight - 48) / std::max(1, renderer.getLineHeight(replyFont)+5));
  }
  std::string elapsed() const { return "In elaborazione: " + std::to_string((millis()-jobStarted)/1000) + " s"; }
  static constexpr const char* configPath = "/secondbrain.txt";
  std::vector<std::string> agents, lines;
  static constexpr const char* entries[] = {"I miei agenti", "Conversazioni", "Notifiche", "Comando vocale", "Connessione gateway"};
  static constexpr const char* commands[] = {"Scrivi domanda", "Riepilogo attività", "Prossime priorità"};
  static std::string hex(const unsigned char* data, size_t n) {
    const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { out += digits[data[i] >> 4]; out += digits[data[i] & 15]; }
    return out;
  }
  static bool unhex(const std::string& in, std::vector<unsigned char>& out) {
    if (in.size() % 2) return false;
    auto digit = [](char c) { return c >= '0' && c <= '9' ? c-'0' : c >= 'a' && c <= 'f' ? c-'a'+10 : c >= 'A' && c <= 'F' ? c-'A'+10 : -1; };
    out.clear();
    for (size_t i = 0; i < in.size(); i += 2) {
      int a = digit(in[i]), b = digit(in[i+1]);
      if (a < 0 || b < 0) return false;
      out.push_back(static_cast<unsigned char>(a*16+b));
    }
    return true;
  }
  bool crypt(bool decrypt, const std::vector<unsigned char>& nonce, const std::vector<unsigned char>& challenge, const std::vector<unsigned char>& in,
             std::vector<unsigned char>& out) {
    const std::string material = std::string(decrypt ? "pocket4-tx:" : "pocket4-rx:") + token;
    std::string aad = decrypt ? "pocket4-response" : "pocket4-request";
    aad.append(challenge.begin(), challenge.end());
    unsigned char key[32];
    if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
        reinterpret_cast<const unsigned char*>(material.data()), material.size(), key) != 0) return false;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!rc) {
      if (decrypt && in.size() >= 16) {
        out.resize(in.size()-16);
        rc = mbedtls_gcm_auth_decrypt(&ctx, out.size(), nonce.data(), nonce.size(),
          reinterpret_cast<const unsigned char*>(aad.data()), aad.size(), in.data()+out.size(), 16, in.data(), out.data());
      } else if (!decrypt) {
        out.resize(in.size()+16);
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, in.size(), nonce.data(), nonce.size(),
          reinterpret_cast<const unsigned char*>(aad.data()), aad.size(), in.data(), out.data(), 16, out.data()+in.size());
      } else rc = -1;
    }
    mbedtls_gcm_free(&ctx);
    return rc == 0;
  }
  bool rpc(const std::string& query, std::string& answer) {
    IPAddress ip;
    std::vector<unsigned char> check;
    if (WiFi.status() != WL_CONNECTED || !ip.fromString(host.c_str()) || ip.toString() != String(host.c_str()) ||
        !(ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) || (ip[0] == 192 && ip[1] == 168)) ||
        token.size() != 32 || !unhex(token, check)) { status = "Verificare Wi-Fi, IP e token"; return false; }
    WiFiClient client;
    HTTPClient http;
    const String base = String("http://") + ip.toString() + ":" + String(port);
    http.setConnectTimeout(2500); http.setTimeout(3000);
    if (!http.begin(client, base + "/challenge")) { status = "Gateway non raggiungibile"; return false; }
    int code = http.GET();
    std::string challenge;
    if (code == 200 && http.getSize() == 24) challenge = http.getString().c_str();
    http.end();
    std::vector<unsigned char> nonce(12), challengeBytes, encrypted, decoded;
    esp_fill_random(nonce.data(), nonce.size());
    if (!unhex(challenge, challengeBytes) || challengeBytes.size() != 12 ||
        !crypt(false, nonce, challengeBytes, std::vector<unsigned char>(query.begin(), query.end()), encrypted)) {
      status = "Challenge non valido"; return false;
    }
    const std::string payload = challenge + hex(nonce.data(), nonce.size()) + hex(encrypted.data(), encrypted.size());
    if (!http.begin(client, base + "/rpc")) { status = "Errore RPC"; return false; }
    http.addHeader("Content-Type", "text/plain");
    code = http.POST(String(payload.c_str()));
    std::string body;
    if (code == 200 && http.getSize() >= 32 && http.getSize() <= 8000) body = http.getString().c_str();
    http.end();
    if (!unhex(body, encrypted) || !crypt(true, nonce, challengeBytes, encrypted, decoded)) {
      status = "Autenticazione fallita"; return false;
    }
    answer.assign(decoded.begin(), decoded.end());
    return true;
  }
  // One NVS entry keeps IP, port and token together across interrupted writes.
  std::string packedConfig() const {
    return host + "\n" + std::to_string(port) + "\n" + token;
  }
  bool validate(const std::string& h, const std::string& p, const std::string& t, uint16_t& parsedPort) {
    IPAddress ip;
    std::vector<unsigned char> check;
    if (!ip.fromString(h.c_str()) || ip.toString() != String(h.c_str()) ||
        !(ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) || (ip[0] == 192 && ip[1] == 168)) ||
        t.size() != 32 || !unhex(t, check) || p.empty() || p.size() > 5) return false;
    unsigned int n = 0;
    for (char c : p) { if (c < '0' || c > '9') return false; n = n*10 + c-'0'; }
    if (n == 0 || n > 65535) return false;
    parsedPort = static_cast<uint16_t>(n);
    return true;
  }
  bool save() {
    Preferences prefs;
    if (!prefs.begin("pocket4", false)) return false;
    const auto packed = packedConfig();
    bool ok = prefs.putString("config", packed.c_str()) == packed.size();
    prefs.end();
    if (!ok || !prefs.begin("pocket4", true)) return false;
    ok = prefs.getString("config", "") == String(packed.c_str());
    prefs.end();
    return ok;
  }
  static std::string trim(const std::string& value) {
    auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    return value.substr(first, value.find_last_not_of(" \t\r\n")-first+1);
  }
  bool parseConfig(std::string raw, std::string& h, uint16_t& p, std::string& t) {
    if (raw.rfind("\xef\xbb\xbf",0) == 0) raw.erase(0,3);
    std::string portText;
    bool header = false, gotHost = false, gotPort = false, gotToken = false;
    size_t start = 0;
    while (start < raw.size()) {
      size_t end = raw.find('\n',start);
      if (end == std::string::npos) end = raw.size();
      auto line = trim(raw.substr(start,end-start));
      start = end+1;
      if (line.empty() || line[0] == '#' || line[0] == ';') continue;
      if (!header) { if (line != "[GATEWAY]") return false; header = true; continue; }
      const auto eq = line.find('=');
      if (eq == std::string::npos) return false;
      auto k = trim(line.substr(0,eq)), v = trim(line.substr(eq+1));
      if (k == "IP" && !gotHost) { h = v; gotHost = true; }
      else if (k == "PORT" && !gotPort) { portText = v; gotPort = true; }
      else if (k == "TOKEN" && !gotToken) { t = v; gotToken = true; }
      else return false;
    }
    return header && gotHost && gotToken && validate(h,gotPort ? portText : "8765",t,p);
  }
  void importConfig() {
    std::string raw, h, t, answer;
    uint16_t p = 8765;
    if (!Storage.readFileToString("POCKET",configPath,512,raw) || !parseConfig(raw,h,p,t)) {
      status = "TXT non valido: conservato"; requestUpdate(); return;
    }
    const auto oldHost = host, oldToken = token;
    const auto oldPort = port;
    host = h; token = t; port = p;
    if (!rpc("health",answer) || answer != "OK" || !save()) {
      host = oldHost; token = oldToken; port = oldPort;
      status = "Import fallito: TXT conservato"; requestUpdate(); return;
    }
    agents.clear(); agentIndex = 0;
    // Delete only the same file that was authenticated and persisted.
    std::string current;
    bool removed = Storage.readFileToString("POCKET",configPath,512,current) && current == raw &&
                   Storage.remove(configPath) && !Storage.exists(configPath);
    fetchAgents();
    status = removed ? "Config importata: TXT rimosso" : "Config salvata: rimuovere TXT";
    requestUpdate();
  }
  void fetchAgents() {
    std::string answer;
    agents.clear(); agentIndex = 0;
    if (rpc("agents", answer) && answer.rfind("ERR ", 0) != 0) {
      size_t start = 0;
      while (start < answer.size() && agents.size() < 24) {
        size_t end = answer.find('\n', start);
        if (end == std::string::npos) end = answer.size();
        if (end > start && end-start <= 40) agents.push_back(answer.substr(start,end-start));
        start = end+1;
      }
      status = agents.empty() ? "Elenco vuoto" : "Gateway autenticato";
      if (!agents.empty() && !save()) status = "Config non salvata";
    }
    requestUpdate();
  }
  void enterToken() {
    auto keyboard = makeUniqueNoThrow<KeyboardEntryActivity>(renderer, mappedInput, "Token gateway", "", 32, InputType::Password);
    if (!keyboard) return;
    startActivityForResult(std::move(keyboard), [this](const ActivityResult& result) {
      if (!result.isCancelled) if (const auto* v = std::get_if<KeyboardResult>(&result.data)) { token = v->text; fetchAgents(); }
    });
  }
  void enterHost() {
    auto keyboard = makeUniqueNoThrow<KeyboardEntryActivity>(renderer, mappedInput, "IP del PC", host, 15, InputType::Text);
    if (!keyboard) return;
    startActivityForResult(std::move(keyboard), [this](const ActivityResult& result) {
      if (!result.isCancelled) if (const auto* v = std::get_if<KeyboardResult>(&result.data)) { host = v->text; enterToken(); }
    });
  }
  void connectGateway(bool configure) {
    auto next = [this, configure]() {
      if (Storage.exists(configPath)) { importConfig(); return; }
      if (configure || host.empty() || token.empty()) enterHost(); else fetchAgents();
    };
    if (WiFi.status() == WL_CONNECTED) { next(); return; }
    auto wifi = makeUniqueNoThrow<WifiSelectionActivity>(renderer, mappedInput, true);
    if (!wifi) return;
    startActivityForResult(std::move(wifi), [this, next](const ActivityResult& result) {
      if (!result.isCancelled && WiFi.status() == WL_CONNECTED) next();
      else { status = "Wi-Fi non collegato"; requestUpdate(); }
    });
  }
  void ask(const std::string& question) {
    if (question.empty() || !job.empty()) return;
    std::string answer;
    if (rpc("ask\n" + agents[agentIndex] + "\n" + question, answer)) {
      if (answer.rfind("JOB\n",0) == 0) { job = answer.substr(4); jobStarted = lastPoll = millis(); status = elapsed(); }
      else status = answer;
    }
    requestUpdate();
  }
  void poll() {
    lastPoll = millis();
    std::string answer;
    if (!rpc("poll\n"+job, answer)) { requestUpdate(); return; }
    if (answer == "WAIT") { status = elapsed(); requestUpdate(); return; }
    job.clear();
    if (answer.rfind("DONE\n",0) != 0) { status = answer; requestUpdate(); return; }
    lines.clear(); page = 0;
    std::string body = answer.substr(5);
    // Keep paragraphs; strip simple Markdown emphasis and inline-code delimiters.
    for (const std::string marker : {"**", "__", "`"}) {
      size_t pos = 0;
      while ((pos = body.find(marker,pos)) != std::string::npos) body.erase(pos,marker.size());
    }
    const int width = renderer.getScreenWidth()-32;
    size_t start = 0;
    while (start < body.size()) {
      size_t end = body.find('\n',start);
      if (end == std::string::npos) end = body.size();
      auto paragraph = body.substr(start,end-start);
      if (!paragraph.empty() && paragraph.back() == '\r') paragraph.pop_back();
      if (paragraph.rfind("### ",0)==0) paragraph.erase(0,4);
      else if (paragraph.rfind("## ",0)==0) paragraph.erase(0,3);
      else if (paragraph.rfind("# ",0)==0) paragraph.erase(0,2);
      if (paragraph.empty()) lines.emplace_back("");
      else {
        auto wrapped = renderer.wrappedText(replyFont,paragraph.c_str(),width,1000);
        lines.insert(lines.end(),wrapped.begin(),wrapped.end());
      }
      start = end+1;
    }
    if (lines.empty()) lines.push_back("Nessuna risposta");
    showingReply = true; status = "Risposta ricevuta"; requestUpdate();
  }
 public:
  SecondBrainActivity(GfxRenderer& r, MappedInputManager& m) : Activity("SecondBrain", r, m) {}
  void onEnter() override {
    Activity::onEnter();
    Preferences prefs;
    if (prefs.begin("pocket4", true)) {
      const std::string packed = prefs.getString("config","").c_str();
      const auto a = packed.find('\n');
      const auto b = a == std::string::npos ? a : packed.find('\n',a+1);
      uint16_t p = 8765;
      if (a != std::string::npos && b != std::string::npos &&
          validate(packed.substr(0,a),packed.substr(a+1,b-a-1),packed.substr(b+1),p)) {
        host = packed.substr(0,a); port = p; token = packed.substr(b+1);
      } else {
        host = prefs.getString("host","").c_str(); token = prefs.getString("token","").c_str();
      }
      prefs.end();
    }
    if (Storage.exists(configPath)) {
      selected = 4; detail = true; status = "TXT trovato: importazione";
      connectGateway(false);
    }
    requestUpdate();
  }
  void onExit() override { WiFi.mode(WIFI_OFF); Activity::onExit(); }
  bool preventAutoSleep() override { return !job.empty(); }
  void loop() override {
    if (!job.empty() && millis()-lastPoll >= 3000) { poll(); return; }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      if (showingReply) showingReply = false;
      else if (agentDetail) { if (!job.empty()) return; agentDetail = false; }
      else if (detail) detail = false;
      else { finish(); return; }
      requestUpdate(); return;
    }
    const bool confirm = mappedInput.wasReleased(MappedInputManager::Button::Confirm);
    if (!detail) {
      navigator.onNext([this] { selected = ButtonNavigator::nextIndex(selected,5); requestUpdate(); });
      navigator.onPrevious([this] { selected = ButtonNavigator::previousIndex(selected,5); requestUpdate(); });
      if (confirm) { detail = true; connectionChoice = 0; requestUpdate(); if ((selected == 0 && agents.empty()) || selected == 4) connectGateway(false); }
    } else if (selected == 4) {
      navigator.onNext([this] { connectionChoice = ButtonNavigator::nextIndex(connectionChoice,2); requestUpdate(); });
      navigator.onPrevious([this] { connectionChoice = ButtonNavigator::previousIndex(connectionChoice,2); requestUpdate(); });
      if (confirm) connectGateway(connectionChoice == 1);
    }
    else if (selected == 0 && showingReply) {
      const int rows = replyRows();
      const int pages = (static_cast<int>(lines.size())+rows-1)/rows;
      navigator.onNext([this,pages] { page = ButtonNavigator::nextIndex(page,pages); requestUpdate(); });
      navigator.onPrevious([this,pages] { page = ButtonNavigator::previousIndex(page,pages); requestUpdate(); });
    } else if (selected == 0 && agentDetail) {
      if (!job.empty()) { if (confirm) poll(); return; }
      navigator.onNext([this] { commandIndex = ButtonNavigator::nextIndex(commandIndex,3); requestUpdate(); });
      navigator.onPrevious([this] { commandIndex = ButtonNavigator::previousIndex(commandIndex,3); requestUpdate(); });
      if (confirm && commandIndex != 0) ask(commandIndex == 1 ? "Riassumi le attività note." : "Quali sono le prossime priorità note?");
      else if (confirm) {
        auto keyboard = makeUniqueNoThrow<KeyboardEntryActivity>(renderer,mappedInput,"Domanda","",200,InputType::Text);
        if (keyboard) startActivityForResult(std::move(keyboard),[this](const ActivityResult& result) {
          if (!result.isCancelled) if (const auto* v = std::get_if<KeyboardResult>(&result.data)) ask(v->text);
        });
      }
    } else if (selected == 0) {
      if (agents.empty()) { if (confirm) connectGateway(false); return; }
      navigator.onNext([this] { agentIndex = ButtonNavigator::nextIndex(agentIndex,static_cast<int>(agents.size())); requestUpdate(); });
      navigator.onPrevious([this] { agentIndex = ButtonNavigator::previousIndex(agentIndex,static_cast<int>(agents.size())); requestUpdate(); });
      if (confirm) { agentDetail = true; commandIndex = 0; status = "Seleziona comando"; requestUpdate(); }
    }
  }
  void render(RenderLock&&) override {
    const auto& metrics = UITheme::getInstance().getMetrics();
    const auto w = renderer.getScreenWidth(), h = renderer.getScreenHeight();
    renderer.clearScreen();
    const std::string header = agentDetail && !agents.empty() ? agents[agentIndex] : "Secondo Cervello 0.4.2";
    GUI.drawHeader(renderer, Rect{0,metrics.topPadding,w,metrics.headerHeight},header.c_str(),nullptr,false);
    const int top = metrics.topPadding+metrics.headerHeight+metrics.verticalSpacing;
    const Rect area{0,top,w,h-top-metrics.buttonHintsHeight};
    auto icon = [](int) { return Book; };
    if (!detail) GUI.drawButtonMenu(renderer,area,5,selected,[](int i){return std::string(entries[i]);},icon);
    else if (showingReply) {
      const int rows = replyRows();
      const int count = std::min(rows,static_cast<int>(lines.size())-page*rows);
      const int step = std::max(1,renderer.getLineHeight(replyFont)+5);
      for (int i=0;i<count;++i) renderer.drawText(replyFont,16,top+8+i*step,lines[page*rows+i].c_str());
      const auto indicator = "Pagina " + std::to_string(page+1) + "/" + std::to_string((lines.size()+rows-1)/rows);
      renderer.drawCenteredText(UI_10_FONT_ID,h-metrics.buttonHintsHeight-25,indicator.c_str());
    } else if (agentDetail && !job.empty()) GUI.drawButtonMenu(renderer,area,2,0,[this](int i){return i == 0 ? status : std::string("Aggiornamento automatico");},icon);
    else if (agentDetail) GUI.drawButtonMenu(renderer,area,4,commandIndex,[this](int i){return i < 3 ? std::string(commands[i]) : status;},icon);
    else if (selected == 4) GUI.drawButtonMenu(renderer,area,2,connectionChoice,[this](int i){return i == 0 ? "Verifica: " + status : std::string("Riconfigura IP e token");},icon);
    else if (selected == 0 && !agents.empty()) GUI.drawButtonMenu(renderer,area,static_cast<int>(agents.size()),agentIndex,[this](int i){return agents[i];},icon);
    else GUI.drawButtonMenu(renderer,area,3,0,[this](int i){return i == 0 ? std::string(entries[selected]) : i == 1 ? status : std::string(selected == 0 || selected == 4 ? "Seleziona" : "Non ancora attivo");},icon);
    const auto labels = mappedInput.mapLabels("Indietro","Seleziona","Su","Giu");
    GUI.drawButtonHints(renderer,labels.btn1,labels.btn2,labels.btn3,labels.btn4);
    renderer.displayBuffer(HalDisplay::FAST_REFRESH);
  }
};
}  // namespace

int HomeActivity::getMenuItemCount() const {
  int count = coverGridUi ? 4 : 5;  // Add Secondo Cervello only to classic home
  if (!recentBooks.empty()) {
    count += recentBooks.size();
  }
  if (hasLibrarySlot()) {
    count++;
  }
  return count;
}

void HomeActivity::loadRecentBooks(int maxBooks) {
  recentBooks.clear();
  const auto& books = RECENT_BOOKS.getBooks();
  recentBooks.reserve(coverGridUi ? maxBooks : std::min(static_cast<int>(books.size()), maxBooks));

  for (const RecentBook& book : books) {
    // Limit to maximum number of recent books
    if (recentBooks.size() >= maxBooks) {
      break;
    }

    // Skip if file no longer exists
    if (RecentBooksStore::isMissing(book)) {
      continue;
    }

    recentBooks.push_back(book);
  }
}

void HomeActivity::fillCoverGridFromLibrary() {
  if (recentBooks.size() >= CoverGridHomeUi::MAX_BOOKS) return;
  // Keep the index and record together off the task stack; reuse for every row.
  struct LibraryReader {
    library::LibraryIndexFile index;
    library::ClixRecord record;
  };
  auto reader = makeUniqueNoThrow<LibraryReader>();
  if (!reader) {
    LOG_ERR("HOME", "OOM: library index");
    return;
  }
  auto& index = reader->index;
  auto& record = reader->record;
  if (!index.open(library::libraryIndexPath())) {
    index.close();
    GUI.drawPopup(renderer, tr(STR_LIBRARY_REBUILDING));
    library::BuildStats stats;
    if (!library::buildLibraryIndex("/", stats, SETTINGS.libraryUseMetadata != 0) ||
        !index.open(library::libraryIndexPath())) {
      LOG_ERR("HOME", "Cannot populate cover grid from library");
      return;
    }
  }
  for (uint16_t row = 0; row < index.bookCount() && recentBooks.size() < CoverGridHomeUi::MAX_BOOKS; ++row) {
    RecentBook book;
    if (!index.readRecord(index.ordinalForRow(library::SortOrder::RecentDesc, row), record) ||
        !index.readPath(record, book.path))
      continue;
    if (std::any_of(recentBooks.begin(), recentBooks.end(),
                    [&](const RecentBook& existing) { return existing.path == book.path; }) ||
        RecentBooksStore::isMissing(book))
      continue;
    if (!index.readTitle(record, book.title) && !index.readName(record, book.title)) continue;
    index.readAuthor(record, book.author);
    if (index.ioFailed()) break;
    recentBooks.push_back(std::move(book));
  }
}

void HomeActivity::resolveGridCoverPaths() {
  for (auto& book : recentBooks) {
    if (!book.coverBmpPath.empty()) continue;
    // Constructors only derive cache paths; no metadata parsing or image generation.
    // Keep these large objects off the task stack and release each before the next book.
    if (FsHelpers::hasReflowableBookExtension(book.path)) {
      auto epub = makeUniqueNoThrow<Epub>(book.path, "/.crosspoint");
      if (!epub) {
        LOG_ERR("HOME", "OOM: EPUB thumbnail path");
        continue;
      }
      book.coverBmpPath = epub->getThumbBmpPath();
    } else if (FsHelpers::hasXtcExtension(book.path)) {
      auto xtc = makeUniqueNoThrow<Xtc>(book.path, "/.crosspoint");
      if (!xtc) {
        LOG_ERR("HOME", "OOM: XTC thumbnail path");
        continue;
      }
      book.coverBmpPath = xtc->getThumbBmpPath();
    }
  }
}

void HomeActivity::loadGridCover(RecentBook& book, int height, bool& showingLoading, Rect& popupRect) {
  if (!book.coverBmpPath.empty() && Storage.exists(UITheme::getCoverThumbPath(book.coverBmpPath, height).c_str()))
    return;
  // Only one parser lives at a time; EPUB/XTC objects exceed the stack budget.
  if (FsHelpers::hasReflowableBookExtension(book.path)) {
    auto epub = makeUniqueNoThrow<Epub>(book.path, "/.crosspoint");
    if (!epub) {
      LOG_ERR("HOME", "OOM: cover EPUB");
      return;
    }
    book.coverBmpPath = epub->getThumbBmpPath();
    if (Storage.exists(epub->getThumbBmpPath(height).c_str())) return;
    if (!showingLoading) {
      showingLoading = true;
      popupRect = GUI.drawPopup(renderer, tr(STR_LOADING_POPUP));
      GUI.fillPopupProgress(renderer, popupRect, 0);
    }
    if (epub->generateThumbBmpFromSource(height)) {
      return;
    }
  } else if (FsHelpers::hasXtcExtension(book.path)) {
    auto xtc = makeUniqueNoThrow<Xtc>(book.path, "/.crosspoint");
    if (!xtc) {
      LOG_ERR("HOME", "OOM: cover XTC");
      return;
    }
    book.coverBmpPath = xtc->getThumbBmpPath();
    if (Storage.exists(xtc->getThumbBmpPath(height).c_str())) return;
    if (!showingLoading) {
      showingLoading = true;
      popupRect = GUI.drawPopup(renderer, tr(STR_LOADING_POPUP));
      GUI.fillPopupProgress(renderer, popupRect, 0);
    }
    if (xtc->load() && xtc->generateThumbBmp(height)) {
      return;
    }
  }
  book.coverBmpPath.clear();
}

void HomeActivity::loadRecentCovers(int coverHeight) {
  recentsLoading = true;
  bool showingLoading = false;
  Rect popupRect;

  int progress = 0;
  for (RecentBook& book : recentBooks) {
    // The cover grid shares one slot size; generating at any other height
    // would rescale the dithered thumb at draw time and alias badly.
    const int thumbHeight = coverGridUi ? coverGridUi->thumbHeightFor() : coverHeight;
    if (coverGridUi) {
      loadGridCover(book, thumbHeight, showingLoading, popupRect);
      ++progress;
      if (showingLoading) GUI.fillPopupProgress(renderer, popupRect, progress * 100 / recentBooks.size());
      continue;
    }
    if (!book.coverBmpPath.empty()) {
      std::string coverPath = UITheme::getCoverThumbPath(book.coverBmpPath, thumbHeight);
      if (!Storage.exists(coverPath.c_str())) {
        // If epub/txt/md, try to load the metadata for title/author and cover
        if (FsHelpers::hasReflowableBookExtension(book.path)) {
          Epub epub(book.path, "/.crosspoint");
          // Skip loading css since we only need metadata here
          epub.load(false, true);

          // Try to generate thumbnail image for Continue Reading card
          if (!showingLoading) {
            showingLoading = true;
            popupRect = GUI.drawPopup(renderer, tr(STR_LOADING_POPUP));
          }
          GUI.fillPopupProgress(renderer, popupRect, 10 + progress * (90 / recentBooks.size()));
          bool success = epub.generateThumbBmp(thumbHeight);
          if (!success) {
            RECENT_BOOKS.updateBook(book.path, book.title, book.author, "");
            book.coverBmpPath = "";
          }
          coverRendered = false;
          requestUpdate();
        } else if (FsHelpers::hasXtcExtension(book.path)) {
          // Handle XTC file
          Xtc xtc(book.path, "/.crosspoint");
          if (xtc.load()) {
            // Try to generate thumbnail image for Continue Reading card
            if (!showingLoading) {
              showingLoading = true;
              popupRect = GUI.drawPopup(renderer, tr(STR_LOADING_POPUP));
            }
            GUI.fillPopupProgress(renderer, popupRect, 10 + progress * (90 / recentBooks.size()));
            bool success = xtc.generateThumbBmp(thumbHeight);
            if (!success) {
              RECENT_BOOKS.updateBook(book.path, book.title, book.author, "");
              book.coverBmpPath = "";
            }
            coverRendered = false;
            requestUpdate();
          }
        }
      }
    }
    progress++;
  }

  recentsLoaded = true;
  recentsLoading = false;
}

void HomeActivity::onEnter() {
  Activity::onEnter();

  hasOpdsServers = OPDS_STORE.hasServers();
  // Plugin System is the global opt-in. Once enabled, expose the Plugins entry
  // even when no SD plugins are installed yet so Plugin Hub can be installed
  // from inside the Plugins screen (or users can sideload plugins manually).
  hasPlugins = SETTINGS.pluginsEnabled != 0;

  const auto& metrics = UITheme::getInstance().getMetrics();
  if (UITheme::getInstance().hasCoverGridHome()) {
    // Screen-lifetime interaction tables and component properties exceed the stack budget.
    coverGridUi = makeUniqueNoThrow<CoverGridHomeUi>(renderer);
    if (!coverGridUi) LOG_ERR("HOME", "OOM: cover grid UI; using standard home");
  }
  loadRecentBooks(coverGridUi ? CoverGridHomeUi::MAX_BOOKS : metrics.homeRecentBooksCount);
  hasContinueReading = !recentBooks.empty();
  if (coverGridUi) {
    fillCoverGridFromLibrary();
    resolveGridCoverPaths();
    coverGridUi->begin(recentBooks, hasLibrarySlot(), hasContinueReading);
  }

  const auto base = static_cast<int>(recentBooks.size());
  selectorIndex = initialMenuItem == HomeMenuItem::NONE ? 0 : base + menuItemToIndex(initialMenuItem, hasLibrarySlot());

  // Trigger first update
  requestUpdate();
}

void HomeActivity::onExit() {
  Activity::onExit();

  coverGridUi.reset();

  // Free the stored cover buffer if any
  freeCoverBuffer();
}

bool HomeActivity::storeCoverBuffer() {
  // render() must have already set the cover rect; without it we'd be back to
  // cloning the whole framebuffer.
  if (coverRectW <= 0 || coverRectH <= 0) return false;
  freeCoverBuffer();
  const size_t needed = renderer.getRegionByteSize(coverRectX, coverRectY, coverRectW, coverRectH);
  if (needed == 0) return false;
  coverBuffer = static_cast<uint8_t*>(malloc(needed));
  if (!coverBuffer) {
    LOG_ERR("HOME", "OOM: cover buffer (%u bytes)", (unsigned)needed);
    return false;
  }
  coverBufferSize = needed;
  if (!renderer.copyRegionToBuffer(coverRectX, coverRectY, coverRectW, coverRectH, coverBuffer, coverBufferSize)) {
    free(coverBuffer);
    coverBuffer = nullptr;
    coverBufferSize = 0;
    return false;
  }
  return true;
}

bool HomeActivity::restoreCoverBuffer() {
  if (!coverBuffer || coverRectW <= 0 || coverRectH <= 0) return false;
  return renderer.copyBufferToRegion(coverRectX, coverRectY, coverRectW, coverRectH, coverBuffer, coverBufferSize);
}

void HomeActivity::freeCoverBuffer() {
  if (coverBuffer) {
    free(coverBuffer);
    coverBuffer = nullptr;
  }
  coverBufferSize = 0;
  coverBufferStored = false;
}

void HomeActivity::loop() {
  const int menuCount = getMenuItemCount();
  const auto& metrics = UITheme::getInstance().getMetrics();

  auto activateSelection = [this] {
    if (selectorIndex < recentBooks.size()) {
      onRecentBookSelected(recentBooks[selectorIndex].path);
      return;
    }
    const int menuIndex = selectorIndex - static_cast<int>(recentBooks.size());
    if (!coverGridUi && menuIndex == (hasLibrarySlot() ? 5 : 4)) {
      auto pocket = makeUniqueNoThrow<SecondBrainActivity>(renderer, mappedInput);
      if (pocket) startActivityForResult(std::move(pocket), [](auto&&) {});
      return;
    }
    switch (indexToMenuItem(menuIndex, hasLibrarySlot())) {
      case HomeMenuItem::FILE_BROWSER:
        onFileBrowserOpen();
        break;
      case HomeMenuItem::LIBRARY:
        onLibraryOpen();
        break;
      case HomeMenuItem::OPDS_BROWSER:  // the library slot
        hasPlugins ? onPluginsOpen() : onOpdsBrowserOpen();
        break;
      case HomeMenuItem::FILE_TRANSFER:
        onFileTransferOpen();
        break;
      case HomeMenuItem::SETTINGS_MENU:
        onSettingsOpen();
        break;
      default:
        break;
    }
  };

  // Cover grid home splits navigation by button group (see below); the flat
  // next/previous cycle is for the classic list home only.
  if (!coverGridUi) {
    buttonNavigator.onNext([this, menuCount] {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, menuCount);
      requestUpdate();
    });

    buttonNavigator.onPrevious([this, menuCount] {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, menuCount);
      requestUpdate();
    });
  }

  const auto swipe = mappedInput.wasSwipe();
  if (swipe == MappedInputManager::SwipeDir::Up) {
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, menuCount);
    requestUpdate();
    return;
  }
  if (swipe == MappedInputManager::SwipeDir::Down) {
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, menuCount);
    requestUpdate();
    return;
  }

  // Back is otherwise unused on the home menu: open the most recently read
  // book directly (recentBooks is most-recent-first and already pruned of
  // files missing from the SD card).
  if (mappedInput.wasReleased(MappedInputManager::Button::Back) && hasContinueReading && !recentBooks.empty()) {
    onRecentBookSelected(recentBooks[0].path);
    return;
  }

  if (coverGridUi) {
    const int touched = coverGridUi->selectedAction(mappedInput);
    if (touched >= 0 && touched < menuCount) {
      selectorIndex = touched;
      activateSelection();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      activateSelection();
      return;
    }
    // Side page buttons walk the covers, front Left/Right walk the tabs
    // (selectorIndex is flat: books first, then the tab items). A press while
    // selection sits in the other band jumps into this band first.
    const int bookCount = static_cast<int>(recentBooks.size());
    const auto cycleBand = [this](const int base, const int count, const int dir) {
      if (count <= 0) return;
      int idx = selectorIndex - base;
      if (idx < 0 || idx >= count) {
        idx = dir > 0 ? 0 : count - 1;
      } else {
        idx = (idx + count + dir) % count;
      }
      selectorIndex = base + idx;
      requestUpdate();
    };
    buttonNavigator.onPressAndContinuous({MappedInputManager::Button::Up},
                                         [&cycleBand, bookCount] { cycleBand(0, bookCount, -1); });
    buttonNavigator.onPressAndContinuous({MappedInputManager::Button::Down},
                                         [&cycleBand, bookCount] { cycleBand(0, bookCount, +1); });
    buttonNavigator.onPressAndContinuous({MappedInputManager::Button::Left}, [this, &cycleBand] {
      const int bookCount = static_cast<int>(recentBooks.size());
      cycleBand(bookCount, getMenuItemCount() - bookCount, -1);
    });
    buttonNavigator.onPressAndContinuous({MappedInputManager::Button::Right}, [this, &cycleBand] {
      const int bookCount = static_cast<int>(recentBooks.size());
      cycleBand(bookCount, getMenuItemCount() - bookCount, +1);
    });
    return;
  }

  // Match the rendered cover grid, which lays tiles inside getContentArea()
  // (origin content.x + contentSidePadding, span content.width). Using
  // screen-relative getScreenWidth()/contentSidePadding here offset the touch
  // targets from the drawn covers by content.x on bezel-inset panels (EEGO A4).
  const Rect content = UITheme::getInstance().getContentArea(renderer);
  const int coverColumnCount = std::max(1, metrics.homeRecentBooksCount);
  const int recentCount = std::min(static_cast<int>(recentBooks.size()), coverColumnCount);
  const int coverColumnWidth = (content.width - 2 * metrics.contentSidePadding) / coverColumnCount;
  int touchedBook = -1;
  const auto coverTouch = mappedInput.colTouch(touchedBook, content.x + metrics.contentSidePadding, coverColumnWidth,
                                               recentCount, metrics.homeTopPadding,
                                               metrics.homeTopPadding + metrics.homeCoverTileHeight, coverColumnWidth);
  if (coverTouch != MappedInputManager::RowTouch::None) {
    if (coverTouch == MappedInputManager::RowTouch::Down) {
      if (selectorIndex != touchedBook) {
        selectorIndex = touchedBook;
        requestUpdate();
      }
    } else {
      selectorIndex = touchedBook;
      haptic_feedback::touchAction();
      activateSelection();
    }
    return;
  }

  const int menuTop = metrics.homeTopPadding + metrics.homeCoverTileHeight + metrics.homeMenuTopOffset;
  const int renderedMenuCount =
      menuCount - (metrics.homeContinueReadingInMenu ? 0 : static_cast<int>(recentBooks.size()));
  int menuRow = -1;
  // Row height from the theme, not the metrics table: RoundedRaff draws
  // font-derived rows and the touch grid must match the visuals exactly.
  const int menuRowHeight = GUI.getMenuRowHeight(renderer);
  const auto menuTouch = mappedInput.rowTouch(menuRow, menuTop, menuRowHeight + metrics.menuSpacing, renderedMenuCount,
                                              0, INT32_MAX, menuRowHeight);
  if (menuTouch != MappedInputManager::RowTouch::None) {
    const int touchedIndex =
        metrics.homeContinueReadingInMenu ? menuRow : menuRow + static_cast<int>(recentBooks.size());
    if (menuTouch == MappedInputManager::RowTouch::Down) {
      if (selectorIndex != touchedIndex) {
        selectorIndex = touchedIndex;
        requestUpdate();
      }
    } else {
      selectorIndex = touchedIndex;
      haptic_feedback::touchAction();
      activateSelection();
    }
    return;
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    activateSelection();
  }
}

void HomeActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const auto pageWidth = renderer.getScreenWidth();
  const auto pageHeight = renderer.getScreenHeight();
  // Content columns clear the bezel insets on rounded panels. The header
  // self-insets in drawHeader, so only the cover/menu need it here.
  const Rect content = UITheme::getInstance().getContentArea(renderer);

  renderer.clearScreen();
  if (coverGridUi) {
    coverGridUi->setSelection(selectorIndex);
    UITheme::getInstance().drawCoverGridHome(*coverGridUi);
    // Front Left/Right walk the tabs, so their hints read Left/Right; the
    // side page buttons (unhinted) walk the covers.
    const auto labels = mappedInput.mapLabels(hasContinueReading ? tr(STR_RESUME) : "", tr(STR_SELECT),
                                              tr(STR_DIR_LEFT), tr(STR_DIR_RIGHT));
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer(cleanInitialRefresh && !firstRenderDone ? HalDisplay::HALF_REFRESH
                                                                   : HalDisplay::FAST_REFRESH);
    // Slot heights are recorded during the draw above; a change (first layout
    // pass, orientation switch) means the paths must point at those sizes and
    // any missing thumbs must be generated. Refreshing the paths right away
    // lets the next pass draw already-cached thumbs before generation runs.
    const bool coverSpecChanged = coverGridUi->takeThumbHeightChanged();
    if (coverSpecChanged) {
      coverGridUi->refreshCoverPaths();
      recentsLoaded = false;
    }
    if (!firstRenderDone) {
      firstRenderDone = true;
      requestUpdate();
    } else if (!recentsLoaded && !recentsLoading) {
      loadRecentCovers(CoverGridHomeUi::THUMB_HEIGHT);
      coverGridUi->refreshCoverPaths();
      requestUpdate();
    }
    return;
  }
  bool bufferRestored = coverRendered && coverBufferStored && restoreCoverBuffer();

  // Band spans topPadding..homeTopPadding: the cover tile starts at the fixed
  // homeTopPadding, so the height must shrink by topPadding or the band (and a
  // centered title, e.g. RoundedRaff's book title) sinks into the tile.
  // Home is the stack root: no back button in its header.
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.homeTopPadding - metrics.topPadding},
                 metrics.homeContinueReadingInMenu && !recentBooks.empty() ? recentBooks[0].title.c_str() : nullptr,
                 nullptr, false);

  // Record the tile rect so storeCoverBuffer (called from the theme) knows
  // which sub-region of the framebuffer to snapshot. ~16 KB in Portrait
  // instead of the 48 KB full framebuffer the previous bind captured.
  coverRectX = content.x;
  coverRectY = metrics.homeTopPadding;
  coverRectW = content.width;
  coverRectH = metrics.homeCoverTileHeight;

  GUI.drawRecentBookCover(renderer, Rect{content.x, metrics.homeTopPadding, content.width, metrics.homeCoverTileHeight},
                          recentBooks, selectorIndex, coverRendered, coverBufferStored, bufferRestored,
                          std::bind(&HomeActivity::storeCoverBuffer, this));

  // Build menu items dynamically
  std::vector<const char*> menuItems = {tr(STR_BROWSE_FILES), tr(STR_LIBRARY), tr(STR_FILE_TRANSFER),
                                        tr(STR_SETTINGS_TITLE)};
  std::vector<UIIcon> menuIcons = {Folder, Library, Transfer, Settings};

  if (hasLibrarySlot()) {
    menuItems.insert(menuItems.begin() + 2, hasPlugins ? tr(STR_PLUGINS) : tr(STR_OPDS_BROWSER));
    menuIcons.insert(menuIcons.begin() + 2, Plugins);
  }

  menuItems.push_back("Secondo Cervello");
  menuIcons.push_back(Book);

  if (metrics.homeContinueReadingInMenu && !recentBooks.empty()) {
    // Insert Continue Reading at the top if enabled in theme
    menuItems.insert(menuItems.begin(), tr(STR_CONTINUE_READING));
    menuIcons.insert(menuIcons.begin(), Book);
  }

  GUI.drawButtonMenu(
      renderer,
      Rect{content.x, metrics.homeTopPadding + metrics.homeCoverTileHeight + metrics.homeMenuTopOffset, content.width,
           pageHeight - (metrics.headerHeight + metrics.homeTopPadding + metrics.verticalSpacing +
                         metrics.homeMenuTopOffset + metrics.buttonHintsHeight)},
      static_cast<int>(menuItems.size()),
      metrics.homeContinueReadingInMenu ? selectorIndex : selectorIndex - recentBooks.size(),
      [&menuItems](int index) { return std::string(menuItems[index]); },
      [&menuIcons](int index) { return menuIcons[index]; });

  const auto labels = mappedInput.mapLabels(recentBooks.empty() ? "" : tr(STR_RESUME), tr(STR_SELECT), tr(STR_DIR_UP),
                                            tr(STR_DIR_DOWN));
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);

  renderer.displayBuffer(cleanInitialRefresh && !firstRenderDone ? HalDisplay::HALF_REFRESH : HalDisplay::FAST_REFRESH);

  if (!firstRenderDone) {
    firstRenderDone = true;
    requestUpdate();
  } else if (!recentsLoaded && !recentsLoading) {
    recentsLoading = true;
    const int themeThumbHeight = GUI.homeCoverThumbHeight(renderer);
    loadRecentCovers(themeThumbHeight > 0 ? themeThumbHeight : metrics.homeCoverHeight);
  }
}

void HomeActivity::onRecentBookSelected(const std::string& path) { activityManager.goToReader(path); }

void HomeActivity::onFileBrowserOpen() { activityManager.goToFileBrowser(); }

void HomeActivity::onLibraryOpen() { activityManager.goToLibrary(); }

void HomeActivity::onSettingsOpen() { activityManager.goToSettings(); }

void HomeActivity::onFileTransferOpen() { activityManager.goToFileTransfer(); }

void HomeActivity::onOpdsBrowserOpen() { activityManager.goToBrowser(); }

void HomeActivity::onPluginsOpen() { activityManager.goToPlugins(hasOpdsServers); }
