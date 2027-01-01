package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG303 - bad tempfile permissions & hardcoded shared path
var SampleCodeG303 = []CodeSample{
	{[]string{`
package samples

import (
	"fmt"
	"io/ioutil"
	"os"
	"path"
	"path/filepath"
)

func main() {
	err := ioutil.WriteFile("/tmp/demo2", []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	f, err := os.Create("/tmp/demo2")
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile("/tmp/demo2", []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile("/usr/tmp/demo2", []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile("/tmp/" + "demo2", []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(os.TempDir() + "/demo2", []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(path.Join("/var/tmp", "demo2"), []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(path.Join(os.TempDir(), "demo2"), []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(filepath.Join(os.TempDir(), "demo2"), []byte("This is some data"), 0644)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}
`}, 9, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	demoPath = "/tmp/demo2"
	tmpDir   = "/var/tmp"
)

func main() {
	f, err := os.Create(demoPath)
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile(tmpDir+"/demo2", []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(filepath.Join(tmpDir, "demo2"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
)

func main() {
	err := os.WriteFile(sharedPath, []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}
`, `
package samples

const sharedPath = "/tmp/demo2"
`}, 1, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	dataDir  = "/var/lib/demo"
	dataFile = dataDir + "/demo2"
)

func main() {
	err := os.WriteFile(dataFile, []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(filepath.Join(dataDir, "demo2"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

const createFlags = os.O_RDWR | os.O_CREATE | os.O_TRUNC

func main() {
	f, err := os.OpenFile("/tmp/demo2", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.OpenFile(filepath.Join(os.TempDir(), "demo2"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.OpenFile("/var/tmp/demo2", createFlags, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
)

func open(name string, flag int) {
	f, err := os.OpenFile(name, flag, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}

func main() {
	f, err := os.OpenFile("/tmp/demo2", os.O_RDONLY, 0)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.OpenFile("/tmp/demo2", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.OpenFile("/var/lib/demo/demo2", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	open("/tmp/demo2", os.O_RDONLY)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
)

const tmpDir = "tmp"

func write(name string) {
	err := os.WriteFile(path.Join("/var", "tmp", name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	f, err := os.OpenFile(filepath.Join("/", tmpDir, name), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}

func main() {
	f, err := os.Create(filepath.Join("/", "tmp", "demo2"))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	write("demo2")
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
)

func write(name string) {
	err := os.WriteFile(filepath.Join("/", "tmpdata", name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(path.Join("/var", name, "tmp"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}

func main() {
	f, err := os.Create(filepath.Join("/", "var", "lib", "demo2"))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.Create(filepath.Join())
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	write("demo2")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	name := "/tmp/demo2"
	f, err := os.Create(name)
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	dir := os.TempDir()
	err = os.WriteFile(filepath.Join(dir, "demo2"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	var dataPath = filepath.Join("/var/tmp", "demo2")
	f, err = os.OpenFile(dataPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	logPath := dir + "/demo2.log"
	err = os.WriteFile(logPath, []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}
`}, 4, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

func write(name string) {
	err := os.WriteFile(name, []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}

func main() {
	name := "/var/lib/demo2"
	f, err := os.Create(name)
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	tmpDir, fileName := "/tmp", "demo2"
	err = os.WriteFile(fileName, []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	dir, err := os.MkdirTemp(tmpDir, "demo")
	if err != nil {
		fmt.Println("Error while creating the directory!")
		return
	}
	err = os.WriteFile(filepath.Join(dir, "demo2"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	write("/tmp/demo2")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
)

const logFormat = "/var/tmp/%s.log"

func main() {
	name := "demo2"
	f, err := os.Create(fmt.Sprintf("/tmp/%s", name))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile(fmt.Sprintf(logFormat, name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	dataPath := fmt.Sprintf("/tmp/demo/%s-%d.txt", name, 2)
	f, err = os.OpenFile(dataPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
)

func write(format, dir, name string) {
	err := os.WriteFile(fmt.Sprintf(format, name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	err = os.WriteFile(fmt.Sprintf("%s/%s", dir, name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}

func main() {
	name := "demo2"
	f, err := os.Create(fmt.Sprintf("/tmp%s", name))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	f, err = os.Create(fmt.Sprintf("/var/lib/%s/tmp", name))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile(fmt.Sprintf("/tmp/../etc/%s", name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	write("/tmp/%s", "/tmp", name)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
)

func main() {
	name := "demo2"
	f, err := os.Create(filepath.Clean("/tmp/demo2"))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile(filepath.Clean(filepath.Join(os.TempDir(), name)), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	dataPath := path.Clean("/var/tmp/" + name)
	f, err = os.OpenFile(dataPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}
`}, 3, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
	"path/filepath"
)

func write(name string) {
	err := os.WriteFile(filepath.Clean(name), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
}

func main() {
	f, err := os.Create(filepath.Clean("/tmp/../etc/demo2"))
	if err != nil {
		fmt.Println("Error while writing!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	err = os.WriteFile(filepath.Clean("/var/lib/demo2"), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	dir, err := os.MkdirTemp("", "demo")
	if err != nil {
		fmt.Println("Error while creating the directory!")
		return
	}
	err = os.WriteFile(filepath.Clean(filepath.Join(dir, "demo2")), []byte("This is some data"), 0600)
	if err != nil {
		fmt.Println("Error while writing!")
	}
	write("/tmp/demo2")
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package samples

import (
	"fmt"
	"os"
)

func main() {
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	f, err := os.OpenFile("/tmp/demo2", flags, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	readOnly := os.O_RDONLY
	f, err = os.OpenFile("/tmp/demo2", readOnly, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	writeOnly := os.O_WRONLY
	f, err = os.OpenFile("/tmp/demo2", writeOnly|os.O_CREATE, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
	mutated := os.O_CREATE
	mutated = os.O_RDONLY
	f, err = os.OpenFile("/tmp/demo2", mutated, 0600)
	if err != nil {
		fmt.Println("Error while opening!")
	} else if err = f.Close(); err != nil {
		fmt.Println("Error while closing!")
	}
}
`}, 2, gosec.NewConfig()},
}
