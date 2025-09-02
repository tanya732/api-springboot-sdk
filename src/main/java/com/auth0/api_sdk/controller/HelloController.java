package com.auth0.api_sdk.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {
    @GetMapping("/hello")
    public String hello() {
        System.out.println("Received /hello request");
        return "Hello, Spring Boot is working locally!";
    }
}
