package util

import (
	"fmt"
	"log"
	"os"
)

var (
	logger = log.New(os.Stdout, "[recursor] ", log.LstdFlags)
)

func Info(format string, args ...interface{}) {
	logger.Printf(format, args...)
}

func Error(format string, args ...interface{}) {
	logger.Printf("ERROR: %s", fmt.Sprintf(format, args...))
}
