"""Uses an NVIDIA card as told, one word per line: open, allocate, busy, idle."""

import ctypes
import select
import sys

SPIN = b"""
.version 6.0
.target sm_50
.address_size 64
.visible .entry spin(.param .u64 rounds, .param .u64 result) {
  .reg .u64 %r<3>; .reg .pred %p;
  ld.param.u64 %r0, [rounds]; mov.u64 %r1, 0; mov.u64 %r2, 7;
L: add.u64 %r1, %r1, 1; mul.lo.u64 %r2, %r2, %r2; xor.b64 %r2, %r2, %r1;
  setp.lt.u64 %p, %r1, %r0; @%p bra L;
  // Without a result, the driver would leave out the loop.
  ld.param.u64 %r0, [result]; st.global.u64 [%r0], %r2;
  ret;
}
"""
BLOCK_INSTEAD_OF_SPINNING = 4
ROUNDS = 1 << 24


class Card:
    def __init__(self):
        self.cuda = ctypes.CDLL("libcuda.so.1")
        self.call("cuInit", 0)
        context, module, self.spin = (ctypes.c_void_p() for _ in range(3))
        self.call("cuCtxCreate_v2", ctypes.byref(context), BLOCK_INSTEAD_OF_SPINNING, 0)
        self.call("cuModuleLoadData", ctypes.byref(module), SPIN)
        self.call("cuModuleGetFunction", ctypes.byref(self.spin), module, b"spin")
        self.result = self.allocate(1)

    def call(self, name, *args):
        error = getattr(self.cuda, name)(*args)
        if error:
            sys.exit(f"{name} failed with {error}")

    def allocate(self, mib):
        memory = ctypes.c_uint64()
        self.call("cuMemAlloc_v2", ctypes.byref(memory), ctypes.c_size_t(mib << 20))
        return memory

    def work(self):
        values = [ctypes.c_uint64(ROUNDS), self.result]
        pointers = [ctypes.cast(ctypes.byref(value), ctypes.c_void_p) for value in values]
        size = [256, 1, 1, 256, 1, 1]
        arguments = (ctypes.c_void_p * 2)(*pointers)
        self.call("cuLaunchKernel", self.spin, *size, 0, None, arguments, None)
        self.call("cuCtxSynchronize")


def main():
    print("ready", flush=True)
    card, busy = None, False
    while True:
        if busy:
            card.work()
        if busy and not select.select([sys.stdin], [], [], 0)[0]:
            continue
        word = sys.stdin.readline().strip()
        if word == "open":
            card = Card()
        elif word == "allocate":
            card.allocate(512)
        elif not word:
            break
        busy = word == "busy"
        print("done", flush=True)


if __name__ == "__main__":
    main()
