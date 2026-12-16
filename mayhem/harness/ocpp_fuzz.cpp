// Fuzz harness for MicroOcpp (OCPP 1.6 / 2.0.1 charge-point client).
//
// Build variants (one source, three binaries):
//   default        OCPP 1.6 messages from the central system
//   -DFUZZ_V201    OCPP 2.0.1 messages from the central system
//   -DFUZZ_STORE   persisted JSON state (the flash store) loaded by mocpp_initialize
//
// Protocol targets: the input is a sequence of WebSocket text frames separated by '\n'. Each frame
// is handed to the receive callback the library registers on its Connection, exactly as a real
// WebSocket would (RequestQueue::receiveMessage -> ArduinoJson -> the operation handlers).
//
// The harness's FuzzConnection plays the central system. It holds every CALL the library sends out
// (BootNotification, Authorize, StartTransaction, TransactionEvent, ...) and records its message id.
// When an input frame is a CALLRESULT/CALLERROR (type 3/4) with a string message id, that id is
// rewritten to the oldest held request's id, so the fuzzed payload reaches that operation's
// processConf / processErr. Frames with a non-string id are passed unchanged. While the input has
// no such response frame left, held and new requests are echoed back into the library, which
// answers them itself through its own handlers (the LoopbackConnection behaviour), so the boot
// sequence still completes. Outgoing CALLRESULT/CALLERROR frames are echoed back as well.
//
// Store target: the input is a set of files separated by '\0'; in each record the first '\n'
// separates the file name (e.g. ocpp-config.jsn, localauth.jsn, tx-1-0.json, sc-cm-0.jsn,
// bootstats.jsn, reservations.jsn, ocpp-vars-*.jsn) from its content. The files live in an
// in-memory FilesystemAdapter (the integrator-supplied filesystem interface of mocpp_initialize),
// so nothing touches disk. The first byte selects the protocol version (bit 0: 1.6 / 2.0.1).
//
// StartTransaction CALLs are never echoed: the library's own StartTransaction::createConf numbers
// transactions from a function-local static counter that survives mocpp_deinitialize, so the
// harness answers them itself with a transactionId from tx_counter, which is reset per input
// (delivered on the next mocpp_loop, as a real server answer would be).
//
// Certificate management: build.sh sets MO_ENABLE_CERT_MGMT but not mbedTLS, so mocpp_initialize
// creates no CertificateService. The harness registers an in-memory CertificateStore through the
// public setCertificateStore() after mocpp_initialize, which registers the InstallCertificate,
// DeleteCertificate and GetInstalledCertificateIds handlers. The store does not parse X.509 (that
// is mbedTLS's job in the real store); it derives a deterministic hash from the certificate text.
//
// State: mocpp_initialize/mocpp_deinitialize bracket every input, the clock, the PRNG that
// generates message ids (registered through mocpp_set_rng; build.sh sets MO_CUSTOM_RNG) and the
// StartTransaction counter are reset per input, and the connection, the certificate store and the
// in-memory filesystem are created per input, so each result depends only on that input.
#include <MicroOcpp.h>
#include <MicroOcpp/Core/Connection.h>
#include <MicroOcpp/Core/FilesystemAdapter.h>
#include <MicroOcpp/Model/Certificates/Certificate.h>
#include <MicroOcpp/Platform.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <ArduinoJson.h>

#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

using namespace MicroOcpp;

static unsigned long mtime = 10000;
static unsigned long timer_cb() { return mtime; }

// message-id PRNG (xorshift32), reset per input
static uint32_t rng_state;
static uint32_t fuzz_rng() {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

// transactionId the harness hands out for StartTransaction, reset per input
static int tx_counter;

static void tick(int n) {
    for (int i = 0; i < n; i++) {
        mtime += 100;
        mocpp_loop();
    }
}

namespace {

// A CALLRESULT/CALLERROR frame whose message id is a string (the frames whose id gets rewritten)
static bool isStringIdResponse(JsonDocument &doc) {
    if (!doc.is<JsonArray>()) return false;
    int type = doc[0] | -1;
    return (type == 3 || type == 4) && doc[1].is<const char *>();
}

class FuzzConnection : public Connection {
    ReceiveTXTcallback receiveTXT;
    std::deque<std::pair<std::string, std::string>> held; // (message id, frame) of outgoing CALLs
    std::deque<std::string> confs; // harness answers to StartTransaction, delivered from loop()
    size_t responsesLeft = 0; // string-id CALLRESULT/CALLERROR frames still to come in the input

    bool deliver(const char *msg, size_t len) {
        return receiveTXT ? receiveTXT(msg, len) : false;
    }

    // echo a frame back into the library; a StartTransaction CALL is answered by the harness. That
    // answer is queued and delivered from loop(): sendTXT runs inside RequestQueue::loop, which
    // marks the request as sent only after sendTXT returns, so a response must not arrive earlier.
    bool echo(const char *msg, size_t len) {
        DynamicJsonDocument doc(4 * len + 256);
        if (!deserializeJson(doc, msg, len) && doc.is<JsonArray>() && (doc[0] | -1) == 2 &&
                doc[1].is<const char *>() && doc[2].is<const char *>() &&
                !strcmp(doc[2].as<const char *>(), "StartTransaction")) {
            DynamicJsonDocument conf(len + 256);
            conf.add(3);
            conf.add(doc[1].as<const char *>());
            JsonObject payload = conf.createNestedObject();
            payload["idTagInfo"]["status"] = "Accepted";
            payload["transactionId"] = tx_counter++;
            std::string frame;
            serializeJson(conf, frame);
            confs.push_back(std::move(frame));
            return true;
        }
        return deliver(msg, len);
    }
public:
    // called by Context::loop before RequestQueue::loop
    void loop() override {
        while (!confs.empty()) {
            std::string frame = std::move(confs.front());
            confs.pop_front();
            deliver(frame.data(), frame.size());
        }
    }
    unsigned long getLastConnected() override { return 0; }
    void setReceiveTXTcallback(ReceiveTXTcallback &cb) override { receiveTXT = cb; }

    void setResponsesLeft(size_t n) { responsesLeft = n; }

    // outgoing: the library sends to the central system
    bool sendTXT(const char *msg, size_t len) override {
        if (responsesLeft > 0) {
            DynamicJsonDocument doc(4 * len + 256);
            if (!deserializeJson(doc, msg, len) && doc.is<JsonArray>() && (doc[0] | -1) == 2 &&
                    doc[1].is<const char *>()) {
                held.emplace_back(doc[1].as<const char *>(), std::string(msg, len));
                return true;
            }
        }
        return echo(msg, len);
    }

    // echo every held request back into the library, which answers it itself
    void flush() {
        while (!held.empty()) {
            std::string frame = held.front().second;
            held.pop_front();
            echo(frame.data(), frame.size());
        }
    }

    // incoming: a frame of the fuzz input, sent by the central system
    void receive(const char *msg, size_t len) {
        DynamicJsonDocument doc(4 * len + 256);
        if (deserializeJson(doc, msg, len) || !isStringIdResponse(doc)) {
            deliver(msg, len);
            return;
        }
        if (responsesLeft > 0) responsesLeft--;
        if (held.empty()) {
            deliver(msg, len);
        } else {
            std::string id = held.front().first;
            std::string frame;
            held.pop_front();
            doc[1] = id;
            if (doc.overflowed()) {
                deliver(msg, len);
            } else {
                serializeJson(doc, frame);
                deliver(frame.data(), frame.size());
            }
        }
        if (responsesLeft == 0) flush();
    }
};

// In-memory certificate store, created per input. No X.509 parsing: the hash of an installed
// certificate is derived from its text (FNV-1a), so install/list/delete round-trip.
class MemCertStore : public CertificateStore {
    std::vector<CertificateChainHash> certs;
public:
    GetInstalledCertificateStatus getCertificateIds(const Vector<GetCertificateIdType> &types,
                                                    Vector<CertificateChainHash> &out) override {
        for (auto &c : certs) {
            for (auto t : types) {
                if (t == c.certificateType) {
                    out.push_back(c);
                    break;
                }
            }
        }
        return out.empty() ? GetInstalledCertificateStatus_NotFound : GetInstalledCertificateStatus_Accepted;
    }
    DeleteCertificateStatus deleteCertificate(const CertificateHash &hash) override {
        for (auto it = certs.begin(); it != certs.end(); ++it) {
            if (ocpp_cert_equals(&it->certificateHashData, &hash)) {
                certs.erase(it);
                return DeleteCertificateStatus_Accepted;
            }
        }
        return DeleteCertificateStatus_NotFound;
    }
    InstallCertificateStatus installCertificate(InstallCertificateType type, const char *certificate) override {
        if (!certificate || !*certificate) return InstallCertificateStatus_Rejected;
        CertificateChainHash c;
        switch (type) {
            case InstallCertificateType_V2GRootCertificate: c.certificateType = GetCertificateIdType_V2GRootCertificate; break;
            case InstallCertificateType_MORootCertificate: c.certificateType = GetCertificateIdType_MORootCertificate; break;
            case InstallCertificateType_CSMSRootCertificate: c.certificateType = GetCertificateIdType_CSMSRootCertificate; break;
            case InstallCertificateType_ManufacturerRootCertificate: c.certificateType = GetCertificateIdType_ManufacturerRootCertificate; break;
            default: return InstallCertificateStatus_Rejected;
        }
        uint64_t h = 1469598103934665603ULL;
        for (const char *p = certificate; *p; p++) {
            h ^= (unsigned char)*p;
            h *= 1099511628211ULL;
        }
        memset(&c.certificateHashData, 0, sizeof(c.certificateHashData));
        c.certificateHashData.hashAlgorithm = HashAlgorithmType_SHA256;
        for (int i = 0; i < 32; i++) {
            c.certificateHashData.issuerNameHash[i] = (unsigned char)(h >> (8 * (i % 8)));
            c.certificateHashData.issuerKeyHash[i] = (unsigned char)(h >> (8 * ((i + 3) % 8)));
        }
        for (int i = 0; i < 8; i++) {
            c.certificateHashData.serialNumber[i] = (unsigned char)(h >> (8 * i));
        }
        c.certificateHashData.serialNumber[0] |= 1; // no leading zero byte
        c.certificateHashData.serialNumberLen = 8;
        for (auto &e : certs) {
            if (ocpp_cert_equals(&e.certificateHashData, &c.certificateHashData)) return InstallCertificateStatus_Accepted;
        }
        certs.push_back(c);
        return InstallCertificateStatus_Accepted;
    }
};

} // namespace

#ifdef FUZZ_STORE
namespace {

class MemFile : public FileAdapter {
    std::string &data;
    bool writable;
    size_t pos = 0;
public:
    MemFile(std::string &d, bool w) : data(d), writable(w) { }
    size_t read(char *buf, size_t len) override {
        if (pos >= data.size()) return 0;
        size_t n = data.size() - pos;
        if (n > len) n = len;
        memcpy(buf, data.data() + pos, n);
        pos += n;
        return n;
    }
    size_t write(const char *buf, size_t len) override {
        if (!writable) return 0;
        if (data.size() < pos + len) data.resize(pos + len);
        memcpy(&data[pos], buf, len);
        pos += len;
        return len;
    }
    size_t seek(size_t offset) override {
        pos = offset;
        return 0;
    }
    int read() override {
        if (pos >= data.size()) return -1;
        return (unsigned char)data[pos++];
    }
};

class MemFilesystem : public FilesystemAdapter {
public:
    std::map<std::string, std::string> files; // key: path as the library names it (with prefix)
    int stat(const char *path, size_t *size) override {
        auto it = files.find(path);
        if (it == files.end()) return -1;
        *size = it->second.size();
        return 0;
    }
    std::unique_ptr<FileAdapter> open(const char *fn, const char *mode) override {
        bool write = mode && (strchr(mode, 'w') || strchr(mode, 'a'));
        auto it = files.find(fn);
        if (!write) {
            if (it == files.end()) return nullptr;
            return std::unique_ptr<FileAdapter>(new MemFile(it->second, false));
        }
        std::string &d = files[fn];
        if (strchr(mode, 'w')) d.clear();
        auto f = std::unique_ptr<FileAdapter>(new MemFile(d, true));
        if (strchr(mode, 'a')) f->seek(d.size());
        return f;
    }
    bool remove(const char *fn) override {
        return files.erase(fn) > 0;
    }
    int ftw_root(std::function<int(const char *fpath)> fn) override {
        // the library expects names relative to the store root (without MO_FILENAME_PREFIX)
        const std::string prefix = MO_FILENAME_PREFIX;
        std::vector<std::string> names;
        for (auto &kv : files) {
            if (kv.first.compare(0, prefix.size(), prefix) == 0) {
                names.push_back(kv.first.substr(prefix.size()));
            }
        }
        for (auto &n : names) {
            int r = fn(n.c_str());
            if (r != 0) return r;
        }
        return 0;
    }
};

} // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mtime = 10000;
    mocpp_set_timer(timer_cb);
    rng_state = 0x2545F491u;
    mocpp_set_rng(fuzz_rng);
    tx_counter = 1000;
    FuzzConnection loopback;

#ifdef FUZZ_STORE
    if (size < 1) return -1;
    bool v201 = data[0] & 1;
    data++;
    size--;
    auto fs = std::make_shared<MemFilesystem>();
    size_t start = 0;
    for (size_t i = 0; i <= size; i++) {
        if (i == size || data[i] == '\0') {
            const char *rec = (const char *)data + start;
            size_t len = i - start;
            const char *nl = (const char *)memchr(rec, '\n', len);
            if (nl && nl > rec) {
                std::string name = MO_FILENAME_PREFIX + std::string(rec, nl - rec);
                fs->files[name] = std::string(nl + 1, rec + len - (nl + 1));
            }
            start = i + 1;
        }
    }
    mocpp_initialize(loopback, ChargerCredentials("fuzz"), fs, false,
                     v201 ? ProtocolVersion(2,0,1) : ProtocolVersion(1,6));
#else
    // count the response frames first, so the requests they answer are held from the start
    size_t responses = 0;
    for (size_t i = 0, b = 0; i <= size; i++) {
        if (i == size || data[i] == '\n') {
            if (i > b) {
                DynamicJsonDocument doc(4 * (i - b) + 256);
                if (!deserializeJson(doc, (const char *)data + b, i - b) && isStringIdResponse(doc)) {
                    responses++;
                }
            }
            b = i + 1;
        }
    }
    loopback.setResponsesLeft(responses);
#ifdef FUZZ_V201
    mocpp_initialize(loopback, ChargerCredentials("fuzz"), nullptr, false, ProtocolVersion(2,0,1));
#else
    mocpp_initialize(loopback, ChargerCredentials("fuzz"), nullptr, false, ProtocolVersion(1,6));
#endif
#endif

    setCertificateStore(std::unique_ptr<CertificateStore>(new MemCertStore()));

    // integrator inputs/outputs, so the handlers that depend on them are live
    setConnectorPluggedInput([] () { return true; });
    setEnergyMeterInput([] () { return 1000; });
    setPowerMeterInput([] () { return 11000.f; });
    setEvReadyInput([] () { return true; });
    setEvseReadyInput([] () { return true; });
    setSmartChargingOutput([] (float, float, int) { });
    setOnResetNotify([] (bool) { return true; });
    setOnResetExecute([] (bool) { });
    setOnUnlockConnectorInOut([] () { return UnlockConnectorResult_Unlocked; });

    tick(5);

#ifndef FUZZ_STORE
    size_t start = 0;
    for (size_t i = 0; i <= size; i++) {
        if (i == size || data[i] == '\n') {
            if (i > start) {
                loopback.receive((const char *)data + start, i - start);
                tick(3);
            }
            start = i + 1;
        }
    }
    loopback.flush();
#endif
    // enough loops for a StartTransaction sent late to be answered (its answer arrives on the next loop)
    tick(10);

    mocpp_deinitialize();
    return 0;
}
