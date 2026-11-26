CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Iinclude
LDFLAGS ?= -lpthread
BINS = gateway_server fix_client gateway_trace tests_bin fuzz_bin
all: $(BINS)
gateway_server: src/gateway_server.cpp include/*.h
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)
fix_client: src/fix_client.cpp include/*.h
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)
gateway_trace: src/gateway_trace.cpp include/*.h
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)
tests_bin: tests/tests.cpp include/*.h
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)
fuzz_bin: tests/fuzz.cpp include/*.h
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)
check: tests_bin
	./tests_bin
asan:
	$(CXX) -std=c++17 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -Iinclude tests/tests.cpp -o tests_asan $(LDFLAGS) && ./tests_asan
tsan:
	$(CXX) -std=c++17 -O1 -g -fsanitize=thread -Iinclude tests/tests.cpp -o tests_tsan $(LDFLAGS) && ./tests_tsan
fuzz-asan:
	$(CXX) -std=c++17 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -Iinclude tests/fuzz.cpp -o fuzz_asan $(LDFLAGS)
	./fuzz_asan parse 500000 1 && ./fuzz_asan session 20000 1
trace: gateway_trace
	./gateway_trace > docs/trace.json
clean:
	rm -f $(BINS) tests_asan tests_tsan fuzz_asan
