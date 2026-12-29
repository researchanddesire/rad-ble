// Host-compiled tests for renewing a value while clients read it.
// Build: c++ -std=c++17 -I src tests/native/test_value.cpp

#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#include "RadBleValue.h"

using radble::MAX_MESSAGE_BYTES;

namespace {

int failures = 0;

void expect(bool condition, const char *what, int line) {
  if (condition) return;
  ++failures;
  std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define EXPECT(condition) expect((condition), #condition, __LINE__)

// NimBLE's lock. The host task holds it while it copies a value into the
// answer to a read; the task that holds it may take it again.
int lockDepth = 0;
int lockedSections = 0;

struct Lock {
  Lock() {
    if (lockDepth++ == 0) ++lockedSections;
  }
  ~Lock() { --lockDepth; }
};

// Stores a value in the same steps as NimBLEAttValue::setValue (2.6.0) and
// notes what a read could find between them.
class Characteristic {
public:
  Characteristic(const std::string &text, size_t capacity)
      : bytes_(text.begin(), text.end()), length_(text.size()) {
    bytes_.resize(capacity + 1);
    look();
  }

  void setValue(const uint8_t *data, size_t length) {
    length_ = 0;
    look();
    bytes_[0] = 0;
    look();
    if (length == 0) return;
    if (length > 512) {  // logs the error and leaves the value empty
      waitedUnderLock = waitedUnderLock || lockDepth > 0;
      return;
    }
    if (length >= bytes_.size()) {
      waitedUnderLock = waitedUnderLock || lockDepth > 0;
      bytes_.resize(length + 1);
    }
    {
      const Lock lock;
      std::memcpy(bytes_.data(), data, length);
      length_ = length;
      bytes_[length] = 0;
    }
  }

  // Every answer a read could have given up to now. The host task takes the
  // length first and copies the bytes a moment later, both under one lock. A
  // step of the writer that does not wait for the lock can fall in between.
  std::set<std::string> answers() {
    look();
    std::set<std::string> found;
    for (size_t first = 0; first < moments_.size(); ++first)
      for (size_t second = first; second < moments_.size() &&
                                  moments_[second].section ==
                                      moments_[first].section;
           ++second)
        found.insert(moments_[second].bytes.substr(0, moments_[first].length));
    return found;
  }

  std::string text() const {
    return {reinterpret_cast<const char *>(bytes_.data()), length_};
  }

  // Memory was asked for, or a log line written, while reads had to wait.
  bool waitedUnderLock = false;

private:
  struct Moment {
    std::string bytes;
    size_t length;
    int section;
  };

  void look() {
    if (lockDepth > 0) return;  // the host task waits for the lock
    moments_.push_back({{bytes_.begin(), bytes_.end()}, length_,
                        lockedSections});
  }

  std::vector<uint8_t> bytes_;
  size_t length_;
  std::vector<Moment> moments_;
};

bool renew(Characteristic &characteristic, const std::string &text,
           size_t room = MAX_MESSAGE_BYTES) {
  return radble::value::renew<Lock>(
      characteristic, reinterpret_cast<const uint8_t *>(text.data()),
      text.size(), room);
}

const std::string before = R"({"state":"menu","sequence":41})";
const std::string after = R"({"state":"strokeEngine.idle","sequence":42})";

// The fault: both unreadable answers that were recorded from a device. If this
// fails, the stand-in no longer shows what the other tests must not find.
void testPlainStoreCanBeReadHalfDone() {
  Characteristic state(before, MAX_MESSAGE_BYTES);
  state.setValue(reinterpret_cast<const uint8_t *>(after.data()),
                 after.size());
  std::string zeroFirst = before;
  zeroFirst[0] = '\0';
  EXPECT(state.answers() ==
         (std::set<std::string>{before, "", zeroFirst, after}));
}

void testReadGetsTheTextBeforeOrTheNewOne() {
  Characteristic state(before, MAX_MESSAGE_BYTES);
  EXPECT(renew(state, after));
  EXPECT(state.answers() == (std::set<std::string>{before, after}));
  EXPECT(state.text() == after);
  EXPECT(!state.waitedUnderLock);
  EXPECT(lockDepth == 0);
}

void testLongestMessage() {
  const std::string longest(MAX_MESSAGE_BYTES, 'x');
  Characteristic state(before, MAX_MESSAGE_BYTES);
  EXPECT(renew(state, longest));
  EXPECT(state.answers() == (std::set<std::string>{before, longest}));
  EXPECT(!state.waitedUnderLock);
}

// NimBLE would refuse it, but only after it had emptied the value.
void testTooLongATextChangesNothing() {
  Characteristic state(before, MAX_MESSAGE_BYTES);
  for (const size_t length : {MAX_MESSAGE_BYTES + 1, size_t{512}, size_t{513},
                              size_t{70000}})
    EXPECT(!renew(state, std::string(length, 'x')));
  EXPECT(state.answers() == (std::set<std::string>{before}));
  EXPECT(state.text() == before);
}

void testEmptyText() {
  Characteristic state(before, MAX_MESSAGE_BYTES);
  EXPECT(renew(state, ""));
  EXPECT(state.answers() == (std::set<std::string>{before, ""}));
}

// Without the room, NimBLE asks for memory. Reads must not wait for that.
void testGrowingValueIsStoredWithoutTheLock() {
  Characteristic surface(before, before.size());
  EXPECT(renew(surface, after, before.size()));
  EXPECT(surface.text() == after);
  EXPECT(!surface.waitedUnderLock);

  // Now that it has grown, the same length is stored in one step.
  Characteristic grown(before, after.size());
  EXPECT(renew(grown, after, after.size()));
  EXPECT(grown.answers() == (std::set<std::string>{before, after}));
  EXPECT(!grown.waitedUnderLock);
}

}  // namespace

int main() {
  testPlainStoreCanBeReadHalfDone();
  testReadGetsTheTextBeforeOrTheNewOne();
  testLongestMessage();
  testTooLongATextChangesNothing();
  testEmptyText();
  testGrowingValueIsStoredWithoutTheLock();
  if (failures != 0) {
    std::fprintf(stderr, "%d value check(s) failed\n", failures);
    return 1;
  }
  std::puts("value tests passed");
  return 0;
}
