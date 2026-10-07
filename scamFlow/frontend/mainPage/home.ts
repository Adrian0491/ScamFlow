import { Component, OnDestroy, OnInit } from '@angular/core';
//import { MatButtonModule } from '@angular/material/button';
//import {UserService} from "../../services/user.service";
import {Router} from "@angular/router";

@Component({
  selector: 'app-home',
  templateUrl: './home.ng.html',
  styleUrls: ['./home.css']
})

export class HomeComponent implements OnInit, OnDestroy {
  title = 'scamFlow';

  ngOnInit(): void {
    console.log('HomeComponent initialized');
  }

  ngOnDestroy(): void {
    console.log('HomeComponent destroyed');
  }

}