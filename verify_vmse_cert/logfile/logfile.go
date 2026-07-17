package logfile

import "fmt"

// Errorf 本地验证用桩，替代业务里的 logfile。
func Errorf(format string, args ...interface{}) {
	fmt.Printf(format+"\n", args...)
}
