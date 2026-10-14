import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    title: 'ScamFlow',
    loadComponent: () => import('./mainPage/home').then((m) => m.HomeComponent),
  },
  {
    path: 'analyses/:id',
    title: 'Analysis · ScamFlow',
    loadComponent: () =>
      import('./analysisDetail/analysis-detail').then((m) => m.AnalysisDetailComponent),
  },
  { path: '**', redirectTo: '' },
];
