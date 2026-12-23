// NetScope is a desktop network scanner: it finds the devices of a
// network, works out what they are and what they run, scans their ports,
// and carries the tools to look closer.
package main

import (
	"log"
	"os"

	"github.com/egoist/mygo"
)

var mainWindow *mygo.Window

func main() {
	// Generating the TypeScript client also runs main, perhaps while the
	// app is open: only a real start competes for the single instance.
	if os.Getenv("MYGO_GENERATE") == "" {
		if !mygo.App.RequestSingleInstanceLock() {
			return
		}
		mygo.App.OnSecondInstance(func([]string, string) {
			if mainWindow != nil {
				mainWindow.Show()
				mainWindow.Focus()
			}
		})
	}

	mygo.Bind(Scanner{})
	mygo.Bind(Tools{})
	mygo.Bind(Library{})
	mygo.Bind(System{})

	mygo.App.WhenReady(func() {
		if st, err := lib(); err == nil {
			applyTheme(st.Settings().Theme)
		} else {
			log.Println("cannot open the app's data:", err)
		}
		mainWindow = mygo.NewWindow(mygo.WindowOptions{
			Title:     "NetScope",
			Width:     1320,
			Height:    840,
			MinWidth:  980,
			MinHeight: 620,
			// The page draws the title bar; the window keeps its buttons.
			TitleBarStyle:   mygo.TitleBarHidden,
			TitleBarHeight:  40,
			BackgroundColor: "light-dark(#f4f5f7, #0e1114)", // the page's --bg
			StateKey:        "main",
			URL:             "/",
		})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
