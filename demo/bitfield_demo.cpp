#include <cstdint>
#include <cstdio>

struct DemoObject
{
  std::uint8_t pad00[0x10];
  unsigned bReady : 1;
  unsigned bVisible : 1;
  unsigned bLocked : 1;
  unsigned bDirty : 1;
  unsigned bSomeFlag : 1;
  unsigned bOtherFlag : 1;
  unsigned reserved : 2;
  std::uint32_t normalValue;
};

extern "C" __declspec(noinline) int check_flag(DemoObject *this_)
{
  volatile std::uintptr_t raw = reinterpret_cast<std::uintptr_t>(this_);
  auto *this_raw = reinterpret_cast<unsigned char *>(raw);
  if (*(this_raw + 0x10) & 0x10)
    return 7;
  return 3;
}

extern "C" __declspec(noinline) int native_check_flag(DemoObject *this_)
{
  if (this_->bSomeFlag)
    return 11;
  return 5;
}

extern "C" __declspec(noinline) int native_check_normal(DemoObject *this_)
{
  if (this_->normalValue)
    return 13;
  return 2;
}

int main()
{
  DemoObject object = {};
  object.bSomeFlag = 1;
  object.normalValue = 9;
  std::printf(
    "%d %d %d\n",
    check_flag(&object),
    native_check_flag(&object),
    native_check_normal(&object));
  return 0;
}
