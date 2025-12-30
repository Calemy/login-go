package main

import "sync"

type Cache struct {
	m  map[string]*Auth
	mu sync.Mutex
}

func (c *Cache) Get(key string) *Auth {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[key]
}

func (c *Cache) Set(key string, value *Auth) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[key] = value
}
