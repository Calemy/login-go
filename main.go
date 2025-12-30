package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	_ "github.com/joho/godotenv/autoload"
)

type Login struct {
	GrantType    string `json:"grant_type"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	Scope        string `json:"scope"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func main() {
	cache := &Cache{
		m: make(map[string]*Auth),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		var login Login

		if err := json.Unmarshal(body, &login); err != nil {
			w.WriteHeader(400)
			w.Write([]byte(err.Error()))
			return
		}

		c := cache.Get(login.Username)
		if c != nil {
			if c.password == login.Password {
				token, err := c.Get()
				if err != nil {
					w.WriteHeader(500)
					w.Write([]byte(err.Error()))
					return
				}

				data, err := json.Marshal(token)
				if err != nil {
					w.WriteHeader(500)
					w.Write([]byte(err.Error()))
					return
				}

				log.Println("Serving User " + login.Username)

				w.WriteHeader(200)
				w.Write(data)
				return
			}
		}

		auth := &Auth{
			grantType:    "password",
			clientID:     os.Getenv("DEFAULT_CLIENT_ID"),
			clientSecret: os.Getenv("DEFAULT_CLIENT_SECRET"),
			scope:        os.Getenv("DEFAULT_SCOPE"),
			username:     login.Username,
			password:     login.Password,
			http: &http.Client{
				Timeout: time.Second * 15,
			},
		}

		if err := auth.login(); err != nil {
			w.WriteHeader(401)
			w.Write([]byte(err.Error()))
			return
		}

		log.Println("Login complete for User " + login.Username)

		cache.Set(auth.username, auth)

		token, err := auth.Get()
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		data, err := json.Marshal(token)
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		w.WriteHeader(200)
		w.Write(data)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		var login Login

		if err := json.Unmarshal(body, &login); err != nil {
			w.WriteHeader(400)
			w.Write([]byte(err.Error()))
			return
		}

		c := cache.Get(login.ClientID)
		if c != nil {
			token, err := c.Get()
			if err != nil {
				w.WriteHeader(500)
				w.Write([]byte(err.Error()))
				return
			}

			data, err := json.Marshal(token)
			if err != nil {
				w.WriteHeader(500)
				w.Write([]byte(err.Error()))
				return
			}

			log.Println("Serving Client " + login.ClientID)

			w.WriteHeader(200)
			w.Write(data)
			return
		}

		auth := &Auth{
			grantType:    "client_credentials",
			clientID:     login.ClientID,
			clientSecret: login.ClientSecret,
			scope:        "public",
			http: &http.Client{
				Timeout: time.Second * 15,
			},
		}

		if err := auth.login(); err != nil {
			w.WriteHeader(401)
			w.Write([]byte(err.Error()))
			return
		}

		log.Println("Login complete for Client " + login.ClientID)

		cache.Set(auth.clientID, auth)
		token, err := auth.Get()
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		data, err := json.Marshal(token)
		if err != nil {
			w.WriteHeader(500)
			w.Write([]byte(err.Error()))
			return
		}

		w.WriteHeader(200)
		w.Write(data)
	})

	addr := os.Getenv("BIND")
	if addr == "" {
		addr = ":2455"
	}

	log.Println("Running on " + addr)
	http.ListenAndServe(addr, mux)
}
