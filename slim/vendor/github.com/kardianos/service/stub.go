// Package service is a stand-in: on the phone the DNSGuard supervisor starts and stops the program.
package service

import "errors"

type KeyValue map[string]any

type Config struct {
	Name             string
	DisplayName      string
	Description      string
	WorkingDirectory string
	Arguments        []string
	Option           KeyValue
}

type Service interface{ Run() error }

type Interface interface {
	Start(Service) error
	Stop(Service) error
}

var ControlAction = [5]string{"start", "stop", "restart", "install", "uninstall"}

var errNotIncluded = errors.New("service management is not included in this build")

func New(Interface, *Config) (Service, error) { return nil, errNotIncluded }

func Control(Service, string) error { return errNotIncluded }
