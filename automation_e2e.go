//go:build e2e

package main

// Lets mygo-automation drive the app in development and tests. Release
// builds leave it out.
import _ "github.com/egoist/mygo/plugins/automation"
