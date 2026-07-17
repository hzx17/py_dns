package main

import "fmt"

// 本地验证用，替代业务里的 logfile。
var logfile logfileStub

type logfileStub struct{}

func (logfileStub) Errorf(format string, args ...interface{}) {
	fmt.Printf("[log] "+format+"\n", args...)
}
