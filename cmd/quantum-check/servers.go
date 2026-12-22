// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/cybrsoldier/quantum-check/web"
)

var checkName = map[string]string{"web": "website", "ssh": "SSH", "mail": "mail", "login-system": "login system"}

// serverSettings are the options of quantum-check ssh, mail and login-system.
type serverSettings struct {
	ssh   web.SSHOptions
	mail  web.MailOptions
	login web.LoginOptions
}

func registerServerFlags(flags *flag.FlagSet, stderr io.Writer, mode string) *serverSettings {
	settings := &serverSettings{
		ssh:  web.SSHOptions{Port: web.DefaultSSHPort},
		mail: web.MailOptions{MaxServers: web.DefaultMailServers, Name: web.DefaultMailName},

		login: web.LoginOptions{MaxPageBytes: web.DefaultPageBytes},
	}
	connect, answer := &settings.ssh.ConnectTimeout, &settings.ssh.AnswerTimeout
	switch mode {
	case "ssh":
		flags.IntVar(&settings.ssh.Port, "port", web.DefaultSSHPort, "port of the SSH server")
	case "mail":
		connect, answer = &settings.mail.ConnectTimeout, &settings.mail.AnswerTimeout
		registerBudget(flags, stderr, "max-mail-servers", &settings.mail.MaxServers, true, parseIntBudget, "mail servers checked for the domain")
		flags.StringVar(&settings.mail.Name, "mail-name", web.DefaultMailName, "name that the check gives to the mail servers; a few accept only a real one")
	case "login-system":
		connect, answer = &settings.login.ConnectTimeout, &settings.login.AnswerTimeout
		registerBudget(flags, stderr, "max-page-bytes", &settings.login.MaxPageBytes, true, parseInt64Budget, "maximum bytes of one page of the login system")
	default:
		return settings
	}
	*connect, *answer = web.DefaultConnectTimeout, web.DefaultAnswerTimeout
	registerBudget(flags, stderr, "connect-timeout", connect, true, time.ParseDuration, "time to reach one address of a server")
	registerBudget(flags, stderr, "answer-timeout", answer, true, time.ParseDuration, "time for the answers of a server on one connection")
	return settings
}

func (s *serverSettings) valid() error {
	if s.ssh.Port < 1 || s.ssh.Port > 65535 {
		return errors.New("choose a --port from 1 to 65535")
	}
	return web.MailName(s.mail.Name)
}
