// server.go -- Go fixture
package main

type Server struct{ port int }

type Handler interface{ Serve() }

func (s *Server) Listen() error { return nil }

func NewServer(port int) *Server { return &Server{port: port} }
