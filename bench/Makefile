# Benchmark tuần 10 (C native). Dùng:  make setup && make run      (chạy trong thư mục bench/)
# Cần: gcc, make, libssl-dev, git, (python3-matplotlib để vẽ biểu đồ ở bước sau)
ASCON_COMMIT := 446347f21b209f3921c65ece70027c366cbe1693
ASCON_DIR    := third_party/ascon-c
A            := $(ASCON_DIR)/crypto_aead/asconaead128
CC           ?= gcc
CFLAGS       ?= -O2 -Wall -Wextra
INC          := -I$(ASCON_DIR)/tests
# Mặt nạ tắt AES-NI và PCLMULQDQ trong OpenSSL (xem man OPENSSL_ia32cap): mô phỏng CPU không có tăng tốc AES
NOAES        := ~0x200000200000000

REF_SRC   := $(A)/ref/aead.c $(A)/ref/printstate.c
OPT64_SRC := $(A)/opt64/aead.c $(A)/opt64/permutations.c $(A)/opt64/printstate.c

all: setup bin/bench_ascon_ref bin/bench_ascon_opt64 bin/bench_pk

setup: $(ASCON_DIR)/.git/HEAD

$(ASCON_DIR)/.git/HEAD:
	mkdir -p third_party
	git clone https://github.com/ascon/ascon-c.git $(ASCON_DIR)
	git -C $(ASCON_DIR) checkout $(ASCON_COMMIT)

$(REF_SRC) $(OPT64_SRC): $(ASCON_DIR)/.git/HEAD

bin:
	mkdir -p bin results

bin/bench_ascon_ref: bench_aead.c bench_common.h $(REF_SRC) | bin
	$(CC) $(CFLAGS) -DASCON_IMPL='"ascon-ref"' $(INC) -I$(A)/ref -o $@ bench_aead.c $(REF_SRC) -lcrypto

bin/bench_ascon_opt64: bench_aead.c bench_common.h $(OPT64_SRC) | bin
	$(CC) $(CFLAGS) -DASCON_IMPL='"ascon-opt64"' $(INC) -I$(A)/opt64 -o $@ bench_aead.c $(OPT64_SRC) -lcrypto

bin/bench_pk: bench_pk.c bench_common.h | bin
	$(CC) $(CFLAGS) -o $@ bench_pk.c -lcrypto

# Hai biến thể ASCON chạy lần lượt, gộp thành một CSV (chỉ giữ một dòng tiêu đề).
results/aead_default.csv: all
	./bin/bench_ascon_ref > results/.ref.csv
	./bin/bench_ascon_opt64 > results/.opt.csv
	cat results/.ref.csv > $@ && tail -n +2 results/.opt.csv >> $@ && rm results/.ref.csv results/.opt.csv

results/aead_noaesni.csv: all
	OPENSSL_ia32cap='$(NOAES)' ./bin/bench_ascon_ref > results/.ref.csv
	OPENSSL_ia32cap='$(NOAES)' ./bin/bench_ascon_opt64 > results/.opt.csv
	cat results/.ref.csv > $@ && tail -n +2 results/.opt.csv >> $@ && rm results/.ref.csv results/.opt.csv

results/pk.csv: all
	./bin/bench_pk > $@

# Kích thước mã máy của ASCON-AEAD128 (chỉ phần AEAD + hoán vị), biên dịch -O2 và -Os
results/code_size.txt: setup | bin
	@rm -f $@
	@for opt in -O2 -Os; do for v in ref opt64; do \
	  srcs="$(A)/$$v/aead.c"; [ -f $(A)/$$v/permutations.c ] && srcs="$$srcs $(A)/$$v/permutations.c"; \
	  rm -f bin/size_*.o; \
	  for f in $$srcs; do $(CC) $$opt $(INC) -I$(A)/$$v -c $$f -o bin/size_$$(basename $$f .c).o; done; \
	  echo "== ascon-aead128 $$v $$opt (x86-64, text/data/bss byte)" >> $@; \
	  size bin/size_*.o | awk 'NR==1 || /size_/ {print}' >> $@; \
	done; done; rm -f bin/size_*.o

results/machine.txt: | bin
	@{ date -u; lscpu | grep -E 'Model name|^CPU\(s\)|MHz|Flags' | sed 's/Flags:.*\(aes\).*/Flags: (có aes)/' ; \
	   gcc --version | head -1; openssl version; uname -sr; } > $@ 2>&1 || true
	@lscpu | grep -q -w aes && echo "AES-NI: có" >> $@ || echo "AES-NI: không" >> $@

run: results/machine.txt results/aead_default.csv results/aead_noaesni.csv results/pk.csv results/code_size.txt
	@echo "Xong. Kết quả trong bench/results/"

clean:
	rm -rf bin results/.ref.csv results/.opt.csv

.PHONY: all setup run clean