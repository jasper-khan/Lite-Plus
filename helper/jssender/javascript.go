package jssender

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
	"github.com/dop251/goja_nodejs/require"
	"github.com/jasper-khan/lite-plus-helper/outboundhttp"
)

var (
	scriptTimeout = 30 * time.Second
	httpTimeout   = 20 * time.Second
)

type Runner struct {
	script      string
	sendMu      sync.Mutex
	mu          sync.Mutex
	vm          *goja.Runtime
	noopProgram *goja.Program
	gen         uint64
}

func Validate(script string) error {
	r := &Runner{script: script}
	defer r.Destroy()
	return r.Init()
}

func Send(script, mode, message, title string, eventRaw json.RawMessage) error {
	r := &Runner{script: script}
	defer r.Destroy()
	if err := r.Init(); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(mode), "event") {
		return r.SendEventRaw(eventRaw, message, title)
	}
	return r.SendTextMessage(message, title)
}

func (j *Runner) Init() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.initLocked()
}

func (j *Runner) initLocked() error {
	if j.script == "" {
		return errors.New("JavaScript script is empty")
	}

	j.vm = goja.New()
	if prog, errc := goja.Compile("noop.js", "void 0", false); errc == nil {
		j.noopProgram = prog
	}

	new(require.Registry).Enable(j.vm)
	j.setupGlobals()

	if _, err := j.vm.RunString(j.script); err != nil {
		j.vm = nil
		return fmt.Errorf("failed to load JavaScript script: %v", err)
	}

	sendMessage := j.vm.Get("sendMessage")
	if sendMessage == nil || goja.IsUndefined(sendMessage) {
		j.vm = nil
		return errors.New("sendMessage function not defined in script")
	}
	if _, ok := goja.AssertFunction(sendMessage); !ok {
		j.vm = nil
		return errors.New("sendMessage is not a function")
	}
	return nil
}

func (j *Runner) Destroy() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.abandonLocked()
}

func (j *Runner) abandonLocked() {
	j.gen++
	j.vm = nil
	j.noopProgram = nil
}

func (j *Runner) enqueue(gen uint64, fn func()) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.vm == nil || j.gen != gen {
		return
	}
	fn()
}

func (j *Runner) runMicrotasks() {
	if j.vm == nil {
		return
	}
	if j.noopProgram != nil {
		_, _ = j.vm.RunProgram(j.noopProgram)
		return
	}
	_, _ = j.vm.RunString("void 0")
}

func (j *Runner) SendTextMessage(message, title string) error {
	j.sendMu.Lock()
	defer j.sendMu.Unlock()
	return j.sendTextLocked(message, title)
}

func (j *Runner) sendTextLocked(message, title string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.vm == nil {
		if err := j.initLocked(); err != nil {
			return err
		}
	}
	return j.awaitLocked(func() (goja.Value, error) {
		fn, ok := goja.AssertFunction(j.vm.Get("sendMessage"))
		if !ok {
			return nil, errors.New("sendMessage is not a callable function")
		}
		return fn(goja.Undefined(), j.vm.ToValue(message), j.vm.ToValue(title))
	}, "sendMessage returned false")
}

func (j *Runner) SendEventRaw(eventRaw json.RawMessage, fallbackText, fallbackTitle string) error {
	j.sendMu.Lock()
	defer j.sendMu.Unlock()

	j.mu.Lock()
	if j.vm == nil {
		if err := j.initLocked(); err != nil {
			j.mu.Unlock()
			return err
		}
	}
	fn, ok := goja.AssertFunction(j.vm.Get("sendEvent"))
	if !ok {
		j.mu.Unlock()
		return j.sendTextLocked(fallbackText, fallbackTitle)
	}
	var payload map[string]interface{}
	if len(eventRaw) > 0 {
		if err := json.Unmarshal(eventRaw, &payload); err != nil {
			j.mu.Unlock()
			return fmt.Errorf("failed to unmarshal event: %v", err)
		}
	}
	err := j.awaitLocked(func() (goja.Value, error) {
		return fn(goja.Undefined(), j.vm.ToValue(payload))
	}, "sendEvent returned false")
	j.mu.Unlock()
	return err
}

func (j *Runner) awaitLocked(call func() (goja.Value, error), falseMessage string) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			j.abandonLocked()
			err = fmt.Errorf("JavaScript panic: %v", recovered)
		}
	}()

	gen := j.gen
	result, callErr := call()
	if callErr != nil {
		return fmt.Errorf("JavaScript error: %v", callErr)
	}
	promise, isPromise := result.Export().(*goja.Promise)
	if !isPromise {
		if result != nil && result.ToBoolean() {
			return nil
		}
		return errors.New(falseMessage)
	}

	deadline := time.Now().Add(scriptTimeout)
	for {
		j.runMicrotasks()
		switch promise.State() {
		case goja.PromiseStateFulfilled:
			if !promise.Result().ToBoolean() {
				return errors.New(falseMessage)
			}
			return nil
		case goja.PromiseStateRejected:
			return fmt.Errorf("Promise rejected: %v", promise.Result())
		}
		if !time.Now().Before(deadline) {
			j.abandonLocked()
			return fmt.Errorf("JavaScript execution timeout after %s", scriptTimeout)
		}
		j.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		j.mu.Lock()
		if j.vm == nil || j.gen != gen {
			return fmt.Errorf("JavaScript execution timeout after %s", scriptTimeout)
		}
	}
}

func (j *Runner) setupGlobals() {
	console := j.vm.NewObject()
	writeConsole := func(prefix string, call goja.FunctionCall) goja.Value {
		parts := make([]string, 0, len(call.Arguments))
		for _, arg := range call.Arguments {
			parts = append(parts, arg.String())
		}
		_, _ = fmt.Fprintf(os.Stderr, "%s %s\n", prefix, strings.Join(parts, " "))
		return goja.Undefined()
	}
	console.Set("log", func(call goja.FunctionCall) goja.Value {
		return writeConsole("[js-sender]", call)
	})
	console.Set("error", func(call goja.FunctionCall) goja.Value {
		return writeConsole("[js-sender:error]", call)
	})
	j.vm.Set("console", console)
	j.vm.Set("fetch", j.createFetchFunction())
	j.vm.Set("XMLHttpRequest", j.createXHRConstructor())
	j.vm.Set("setTimeout", func(call goja.FunctionCall) goja.Value {
		callback := call.Argument(0)
		delay := call.Argument(1).ToInteger()
		if delay < 0 {
			delay = 0
		}
		gen := j.gen
		go func() {
			time.Sleep(time.Duration(delay) * time.Millisecond)
			j.enqueue(gen, func() {
				if fn, ok := goja.AssertFunction(callback); ok {
					_, _ = fn(goja.Undefined())
				}
			})
		}()
		return goja.Undefined()
	})
}

func (j *Runner) createFetchFunction() func(goja.FunctionCall) goja.Value {
	return func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			panic(j.vm.NewTypeError("fetch requires at least 1 argument"))
		}
		targetURL := call.Argument(0).String()
		method := "GET"
		requestBody := ""
		headers := make(map[string]string)

		if len(call.Arguments) > 1 {
			optObj := call.Argument(1).ToObject(j.vm)
			if optObj != nil {
				if m := optObj.Get("method"); m != nil && !goja.IsUndefined(m) {
					method = m.String()
				}
				if h := optObj.Get("headers"); h != nil && !goja.IsUndefined(h) {
					if headersObj := h.ToObject(j.vm); headersObj != nil {
						for _, key := range headersObj.Keys() {
							headers[key] = headersObj.Get(key).String()
						}
					}
				}
				if b := optObj.Get("body"); b != nil && !goja.IsUndefined(b) {
					requestBody = b.String()
				}
			}
		}

		promise, resolve, reject := j.vm.NewPromise()
		gen := j.gen

		go func() {
			fail := func(message string) {
				j.enqueue(gen, func() {
					reject(j.vm.ToValue(message))
				})
			}
			defer func() {
				if recovered := recover(); recovered != nil {
					fail(fmt.Sprintf("fetch panic: %v", recovered))
				}
			}()

			var body io.Reader
			if requestBody != "" {
				body = strings.NewReader(requestBody)
			}
			ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
			if err != nil {
				fail(fmt.Sprintf("Failed to create request: %v", err))
				return
			}
			for key, value := range headers {
				req.Header.Set(key, value)
			}

			client := outboundhttp.NewClient(httpTimeout)
			resp, err := client.Do(req)
			if err != nil {
				fail(fmt.Sprintf("Fetch failed: %v", err))
				return
			}
			defer resp.Body.Close()
			bodyBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				fail(fmt.Sprintf("Failed to read response: %v", err))
				return
			}

			statusCode := resp.StatusCode
			statusText := resp.Status
			headerCopy := map[string]string{}
			for key, values := range resp.Header {
				if len(values) > 0 {
					headerCopy[key] = values[0]
				}
			}
			j.enqueue(gen, func() {
				responseObj := j.vm.NewObject()
				responseObj.Set("status", statusCode)
				responseObj.Set("statusText", statusText)
				responseObj.Set("ok", statusCode >= 200 && statusCode < 300)
				headersObj := j.vm.NewObject()
				for key, value := range headerCopy {
					headersObj.Set(key, value)
				}
				responseObj.Set("headers", headersObj)
				responseObj.Set("text", func(goja.FunctionCall) goja.Value {
					textPromise, textResolve, _ := j.vm.NewPromise()
					textResolve(j.vm.ToValue(string(bodyBytes)))
					return j.vm.ToValue(textPromise)
				})
				responseObj.Set("json", func(goja.FunctionCall) goja.Value {
					jsonPromise, jsonResolve, jsonReject := j.vm.NewPromise()
					var result interface{}
					if err := json.Unmarshal(bodyBytes, &result); err != nil {
						jsonReject(j.vm.ToValue(fmt.Sprintf("Failed to parse JSON: %v", err)))
					} else {
						jsonResolve(j.vm.ToValue(result))
					}
					return j.vm.ToValue(jsonPromise)
				})
				resolve(responseObj)
			})
		}()

		return j.vm.ToValue(promise)
	}
}

func (j *Runner) createXHRConstructor() func(goja.ConstructorCall) *goja.Object {
	return func(call goja.ConstructorCall) *goja.Object {
		xhr := call.This
		var method, targetURL string
		headers := make(map[string]string)
		var requestBody string
		async := true

		xhr.Set("readyState", 0)
		xhr.Set("status", 0)
		xhr.Set("statusText", "")
		xhr.Set("responseText", "")
		xhr.Set("response", "")
		xhr.Set("onreadystatechange", goja.Null())
		xhr.Set("onload", goja.Null())
		xhr.Set("onerror", goja.Null())

		xhr.Set("open", func(call goja.FunctionCall) goja.Value {
			if len(call.Arguments) < 2 {
				panic(j.vm.NewTypeError("open requires at least 2 arguments"))
			}
			method = call.Argument(0).String()
			targetURL = call.Argument(1).String()
			if len(call.Arguments) > 2 {
				async = call.Argument(2).ToBoolean()
			}
			xhr.Set("readyState", 1)
			j.callHandler(xhr, "onreadystatechange")
			return goja.Undefined()
		})

		xhr.Set("setRequestHeader", func(call goja.FunctionCall) goja.Value {
			if len(call.Arguments) < 2 {
				panic(j.vm.NewTypeError("setRequestHeader requires 2 arguments"))
			}
			headers[call.Argument(0).String()] = call.Argument(1).String()
			return goja.Undefined()
		})

		xhr.Set("send", func(call goja.FunctionCall) goja.Value {
			if len(call.Arguments) > 0 && !goja.IsUndefined(call.Argument(0)) && !goja.IsNull(call.Argument(0)) {
				requestBody = call.Argument(0).String()
			}
			methodCopy := method
			urlCopy := targetURL
			bodyCopy := requestBody
			headerCopy := make(map[string]string, len(headers))
			for key, value := range headers {
				headerCopy[key] = value
			}
			apply := func(status int, statusText, responseText string, failed bool) {
				xhr.Set("readyState", 4)
				xhr.Set("status", status)
				xhr.Set("statusText", statusText)
				xhr.Set("responseText", responseText)
				xhr.Set("response", responseText)
				if failed {
					j.callHandler(xhr, "onerror")
				} else {
					j.callHandler(xhr, "onload")
				}
				j.callHandler(xhr, "onreadystatechange")
			}
			doRequest := func() (int, string, string, bool) {
				var body io.Reader
				if bodyCopy != "" {
					body = bytes.NewReader([]byte(bodyCopy))
				}
				ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, methodCopy, urlCopy, body)
				if err != nil {
					return 0, err.Error(), "", true
				}
				for key, value := range headerCopy {
					req.Header.Set(key, value)
				}
				client := outboundhttp.NewClient(httpTimeout)
				resp, err := client.Do(req)
				if err != nil {
					return 0, err.Error(), "", true
				}
				defer resp.Body.Close()
				bodyBytes, err := io.ReadAll(resp.Body)
				if err != nil {
					return resp.StatusCode, err.Error(), "", true
				}
				return resp.StatusCode, resp.Status, string(bodyBytes), false
			}
			if async {
				gen := j.gen
				go func() {
					defer func() {
						if recovered := recover(); recovered != nil {
							msg := fmt.Sprintf("Error: %v", recovered)
							j.enqueue(gen, func() { apply(0, msg, "", true) })
						}
					}()
					status, statusText, responseText, failed := doRequest()
					j.enqueue(gen, func() { apply(status, statusText, responseText, failed) })
				}()
			} else {
				status, statusText, responseText, failed := doRequest()
				apply(status, statusText, responseText, failed)
			}
			return goja.Undefined()
		})

		xhr.Set("getAllResponseHeaders", func(goja.FunctionCall) goja.Value {
			return j.vm.ToValue("")
		})
		xhr.Set("getResponseHeader", func(goja.FunctionCall) goja.Value {
			return goja.Null()
		})
		return nil
	}
}

func (j *Runner) callHandler(obj *goja.Object, handlerName string) {
	handler := obj.Get(handlerName)
	if handler != nil && !goja.IsUndefined(handler) && !goja.IsNull(handler) {
		if fn, ok := goja.AssertFunction(handler); ok {
			_, _ = fn(obj)
		}
	}
}
