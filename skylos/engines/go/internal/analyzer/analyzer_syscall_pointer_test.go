package analyzer

import "testing"

const syscallPrelude = `package term

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type winsize struct{ Row, Col, X, Y uint16 }

var _ = syscall.SYS_IOCTL
var _ unsafe.Pointer
var _ unix.Termios

`

const ioctlWrapper = `func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

`

func TestDocumentedSyscallPointersAreNotUnsafeUse(t *testing.T) {
	cases := map[string]map[string]string{
		"struct variable in the argument list": {"a.go": syscallPrelude + `func size(fd uintptr) winsize {
	var ws winsize
	syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	return ws
}
`},
		"x/sys/unix call with its own type": {"a.go": syscallPrelude + `func state(fd uintptr) unix.Termios {
	var t unix.Termios
	unix.RawSyscall6(unix.SYS_IOCTL, fd, 1, uintptr(unsafe.Pointer(&t)), 0, 0, 0)
	return t
}
`},
		"number and array variables": {"a.go": syscallPrelude + `func pair(fd uintptr) {
	count := int32(4)
	var set [128]byte
	syscall.Syscall(1, fd, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&set)))
}
`},
		"local wrapper": {"a.go": syscallPrelude + ioctlWrapper + `func raw(fd int) {
	var old syscall.Termios
	_ = ioctl(fd, 1, unsafe.Pointer(&old))
	changed := old
	_ = ioctl(fd, 2, unsafe.Pointer(&changed))
}

func restore(fd int, old *syscall.Termios) { _ = ioctl(fd, 2, unsafe.Pointer(old)) }
`},
		"wrapper in another file, called from a build variant": {
			"a.go": syscallPrelude + ioctlWrapper,
			"b_plan9.go": `package term

import "unsafe"

func group(fd, pgid int) {
	p := int32(pgid)
	_ = ioctl(fd, 3, unsafe.Pointer(&p))
}

func size(fd int) {
	ws := winsize{}
	_ = ioctl(fd, 3, unsafe.Pointer(&ws))
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G206"), nil)
		})
	}
}

func TestOtherUnsafePointersStayReported(t *testing.T) {
	cases := map[string]map[string]string{
		"address stored before the call": {"a.go": syscallPrelude + `func size(fd uintptr) {
	var ws winsize
	addr := uintptr(unsafe.Pointer(&ws))
	syscall.Syscall(1, fd, 2, addr)
}
`},
		"address changed in the argument list": {"a.go": syscallPrelude + `func size(fd uintptr) {
	var ws winsize
	syscall.Syscall(1, fd, 2, uintptr(unsafe.Pointer(&ws))+4)
}
`},
		"first element of a buffer": {"a.go": syscallPrelude + `func read(fd uintptr, b []byte, n int) {
	syscall.Syscall(0, fd, uintptr(unsafe.Pointer(&b[0])), uintptr(n))
}
`},
		"header of a slice": {"a.go": syscallPrelude + `func read(fd uintptr, b []byte) {
	syscall.Syscall(0, fd, uintptr(unsafe.Pointer(&b)), 1)
}
`},
		"variable of interface type": {"a.go": syscallPrelude + `func set(fd uintptr, v any) {
	syscall.Syscall(0, fd, uintptr(unsafe.Pointer(&v)), 1)
}
`},
		"wide string of unknown length": {"a.go": syscallPrelude + `func open(fd uintptr, name *uint16) {
	syscall.Syscall(16, fd, 1, uintptr(unsafe.Pointer(name)))
}
`},
		"byte pointer of unknown length": {"a.go": syscallPrelude + `func write(fd uintptr, p *byte) {
	syscall.Syscall(0, fd, uintptr(unsafe.Pointer(p)), 64)
}
`},
		"variable of a type from a missing dependency": {"a.go": `package term

import (
	"syscall"
	"unsafe"

	"example.com/kvm"
)

func set(fd uintptr) {
	var regs kvm.Regs
	syscall.Syscall(0, fd, uintptr(unsafe.Pointer(&regs)), 1)
}
`},
		"cast between types": {"a.go": syscallPrelude + `func bits(f float64) uint64 { return *(*uint64)(unsafe.Pointer(&f)) }
`},
		"string built from a pointer": {"a.go": syscallPrelude + `func text(b *byte, n int) string { return unsafe.String(b, n) }
`},
		"function of another package": {"a.go": `package term

import (
	"unsafe"

	"example.com/native"
)

func size(fd int) {
	ws := int32(0)
	native.Ioctl(fd, uintptr(unsafe.Pointer(&ws)))
}
`},
		"variable named like the syscall package": {"a.go": `package term

import "unsafe"

type fake struct{}

func (fake) Syscall(trap, a, b, c uintptr) {}

func size(fd uintptr) {
	var syscall fake
	ws := int32(0)
	syscall.Syscall(1, fd, 2, uintptr(unsafe.Pointer(&ws)))
}
`},
		"wrapper that also reads the memory": {"a.go": syscallPrelude + `func ioctl(fd int, req uint, arg unsafe.Pointer) int64 {
	syscall.Syscall(1, uintptr(fd), uintptr(req), uintptr(arg))
	return load((*int64)(arg))
}

func load(p *int64) int64 { return *p }

func size(fd int) {
	ws := int32(0)
	ioctl(fd, 1, unsafe.Pointer(&ws))
}
`},
		"wrapper that stores the address first": {"a.go": syscallPrelude + `func ioctl(fd int, req uint, arg unsafe.Pointer) {
	addr := uintptr(arg)
	syscall.Syscall(1, uintptr(fd), uintptr(req), addr)
}

func size(fd int) {
	ws := int32(0)
	ioctl(fd, 1, unsafe.Pointer(&ws))
}
`},
		"wrapper that rebinds its parameter": {"a.go": syscallPrelude + `var other unsafe.Pointer

func ioctl(fd int, req uint, arg unsafe.Pointer) {
	arg = other
	syscall.Syscall(1, uintptr(fd), uintptr(req), uintptr(arg))
}

func size(fd int) {
	ws := int32(0)
	ioctl(fd, 1, unsafe.Pointer(&ws))
}
`},
		"one build variant of the wrapper differs": {
			"a.go": syscallPrelude + `func size(fd int) {
	ws := int32(0)
	ioctl(fd, 1, unsafe.Pointer(&ws))
}
`,
			"b_linux.go": `package term

import (
	"syscall"
	"unsafe"
)

` + ioctlWrapper,
			"b_plan9.go": `package term

import "unsafe"

var last unsafe.Pointer

func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	last = arg
	return nil
}
`},
		"local function named like the wrapper": {"a.go": syscallPrelude + ioctlWrapper + `func size(fd int, ioctl func(int, uint, unsafe.Pointer) error) {
	ws := int32(0)
	ioctl(fd, 1, unsafe.Pointer(&ws))
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G206"), []string{"LOW"})
		})
	}
}

const dllPrelude = `package tray

import (
	"syscall"
	"unsafe"
)

type iconData struct {
	Size uint32
	Wnd  uintptr
	Tip  [128]uint16
}

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	procShow = user32.NewProc("ShowIcon")
)

`

func TestLayoutQueriesAreNotUnsafeUse(t *testing.T) {
	files := map[string]string{"a.go": dllPrelude + `type node struct {
	next *node
	val  int64
}

func sizes() (uintptr, uintptr, uintptr) {
	var data iconData
	data.Size = uint32(unsafe.Sizeof(data))
	return unsafe.Offsetof(node{}.val), unsafe.Alignof(data), uintptr(data.Size)
}
`}
	assertSeverities(t, severitiesFor(t, files, "SKY-G206"), nil)
}

func TestAddressArithmeticStaysReported(t *testing.T) {
	files := map[string]string{"a.go": dllPrelude + `func second(p *iconData) unsafe.Pointer {
	base := unsafe.Pointer(p)
	return unsafe.Add(base, unsafe.Sizeof(uint32(0)))
}
`}
	assertSeverities(t, severitiesFor(t, files, "SKY-G206"), []string{"LOW", "LOW"})
}

func TestDocumentedDLLProcPointersAreNotUnsafeUse(t *testing.T) {
	cases := map[string]map[string]string{
		"struct variable to a lazy procedure": {"a.go": dllPrelude + `func show() {
	var data iconData
	data.Size = uint32(unsafe.Sizeof(data))
	procShow.Call(0, uintptr(unsafe.Pointer(&data)))
}
`},
		"procedure declared in another file": {
			"a.go": dllPrelude,
			"b.go": `package tray

import "unsafe"

func hide() {
	var data iconData
	procShow.Call(1, uintptr(unsafe.Pointer(&data)))
}
`},
		"loaded DLL and found procedure": {"a.go": dllPrelude + `func show() error {
	dll := syscall.MustLoadDLL("user32.dll")
	p, err := dll.FindProc("ShowIcon")
	if err != nil {
		return err
	}
	var data iconData
	p.Call(uintptr(unsafe.Pointer(&data)))
	dll.MustFindProc("HideIcon").Call(uintptr(unsafe.Pointer(&data)))
	return nil
}
`},
		"procedure parameter": {"a.go": dllPrelude + `func show(p *syscall.LazyProc) {
	var count int32
	p.Call(uintptr(unsafe.Pointer(&count)))
}
`},
		"x/sys/windows procedure": {"a.go": `package tray

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGet = windows.NewLazySystemDLL("user32.dll").NewProc("GetCursorPos")

type point struct{ X, Y int32 }

func cursor() point {
	var pt point
	procGet.Call(uintptr(unsafe.Pointer(&pt)))
	return pt
}
`},
		"text made by UTF16PtrFromString": {"a.go": dllPrelude + `func notify(title, text string) {
	t, _ := syscall.UTF16PtrFromString(title)
	b, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	procShow.Call(0, uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(t)))
	procShow.Call(0, uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("fixed"))))
}
`},
		"text from a helper that only returns such text": {
			"a.go": dllPrelude + `func wide(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}
`,
			"b.go": `package tray

import "unsafe"

func show(name string) {
	class := wide("TrayWindow")
	procShow.Call(uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(wide(name))))
}
`},
		"byte text to a raw system call": {"a.go": syscallPrelude + `func remove(path string) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINK, uintptr(unsafe.Pointer(p)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			assertSeverities(t, severitiesFor(t, files, "SKY-G206"), nil)
		})
	}
}

func TestOtherDLLProcPointersStayReported(t *testing.T) {
	cases := map[string]map[string]string{
		"Call method of another type": {"a.go": dllPrelude + `type fakeProc struct{}

func (fakeProc) Call(a ...uintptr) (uintptr, uintptr, error) { return 0, 0, nil }

var fake fakeProc

func show() {
	var data iconData
	fake.Call(uintptr(unsafe.Pointer(&data)))
}
`},
		"procedure of unknown type": {"a.go": `package tray

import (
	"unsafe"

	"example.com/winapi"
)

var procShow = winapi.Load("user32.dll").NewProc("ShowIcon")

type iconData struct{ Size uint32 }

func show() {
	var data iconData
	procShow.Call(uintptr(unsafe.Pointer(&data)))
}
`},
		"procedure typed differently in a build variant": {
			"a.go": dllPrelude + `func show() {
	var data iconData
	procHide.Call(uintptr(unsafe.Pointer(&data)))
}
`,
			"b_windows.go": `package tray

import "syscall"

var procHide = syscall.NewLazyDLL("user32.dll").NewProc("HideIcon")
`,
			"b_other.go": `package tray

type stub struct{}

func (stub) Call(a ...uintptr) (uintptr, uintptr, error) { return 0, 0, nil }

var procHide stub
`},
		"address stored before the call": {"a.go": dllPrelude + `func show() {
	var data iconData
	addr := uintptr(unsafe.Pointer(&data))
	procShow.Call(addr)
}
`},
		"address changed in the argument list": {"a.go": dllPrelude + `func show() {
	var data iconData
	procShow.Call(uintptr(unsafe.Pointer(&data)) + 8)
}
`},
		"first element of a wide buffer": {"a.go": dllPrelude + `func title() string {
	buf := make([]uint16, 256)
	procShow.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf)
}
`},
		"wide text parameter": {"a.go": dllPrelude + `func show(name *uint16) {
	procShow.Call(uintptr(unsafe.Pointer(name)))
}
`},
		"wide text variable assigned again": {"a.go": dllPrelude + `func show(name string, other *uint16) {
	p, _ := syscall.UTF16PtrFromString(name)
	if name == "" {
		p = other
	}
	procShow.Call(uintptr(unsafe.Pointer(p)))
}
`},
		"wide text variable whose address is taken": {"a.go": dllPrelude + `func show(name string) {
	p, _ := syscall.UTF16PtrFromString(name)
	swap(&p)
	procShow.Call(uintptr(unsafe.Pointer(p)))
}

func swap(p **uint16) {}
`},
		"helper that can return other memory": {"a.go": dllPrelude + `func wide(s string, fallback *uint16) *uint16 {
	if s == "" {
		return fallback
	}
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func show(name string) {
	procShow.Call(uintptr(unsafe.Pointer(wide(name, nil))))
}
`},
		"wide text of a package variable": {"a.go": dllPrelude + `var className, _ = syscall.UTF16PtrFromString("TrayWindow")

func show() {
	procShow.Call(uintptr(unsafe.Pointer(className)))
}
`},
		"wide text cast to another type": {"a.go": dllPrelude + `func show(name string) {
	p, _ := syscall.UTF16PtrFromString(name)
	procShow.Call(uintptr(unsafe.Pointer((*[64]uint16)(unsafe.Pointer(p)))))
}
`},
		"deferred DLL call": {"a.go": dllPrelude + `func show() {
	var data iconData
	defer procShow.Call(uintptr(unsafe.Pointer(&data)))
}
`},
		"goroutine DLL call": {"a.go": dllPrelude + `func show() {
	var data iconData
	go procShow.Call(uintptr(unsafe.Pointer(&data)))
}
`},
		"mutated wide string terminator": {"a.go": dllPrelude + `func show() {
	p, _ := syscall.UTF16PtrFromString("")
	*p = 'A'
	procShow.Call(uintptr(unsafe.Pointer(p)))
}
`},
		"named return modified by defer": {"a.go": dllPrelude + `func wide(untrusted *uint16) (res *uint16) {
	defer func() { res = untrusted }()
	p, _ := syscall.UTF16PtrFromString("ok")
	return p
}
func show(buf []uint16) {
	procShow.Call(uintptr(unsafe.Pointer(wide(&buf[0]))))
}
`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			got := severitiesFor(t, files, "SKY-G206")
			if len(got) == 0 {
				t.Fatalf("want SKY-G206 reported, got none")
			}
		})
	}
}

func TestDLLPointerIntegerConversionUsesBuiltin(t *testing.T) {
	files := map[string]string{
		"a_windows.go": dllPrelude + `func show() {
	var data iconData
	procShow.Call(uintptr(unsafe.Pointer(&data)))
}
`,
		"b_windows.go": `package tray

import "example.com/demo/address"

var uintptr = address.Of
`,
		"go.mod": "module example.com/demo\n\ngo 1.22\n",
		"address/address.go": `package address

import "unsafe"

func Of(unsafe.Pointer) uintptr { return 0 }
`,
	}
	assertSeverities(t, moduleSeverities(t, files, "SKY-G206"), []string{"LOW"})
}
